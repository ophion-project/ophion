/*
 * IRCX EVENT system per draft-pfenning-irc-extensions-04.
 *
 * EVENT ADD <event> [<mask>]    - subscribe to an event type
 * EVENT DELETE <event> [<mask>] - unsubscribe from an event type
 * EVENT LIST [<event>]          - list current event subscriptions
 *
 * Event types:
 *   CHANNEL  - channel create, destroy, topic, mode, property changes
 *   MEMBER   - join, part, kick, membership mode changes
 *   USER     - nick change, mode change, quit, kill, kline
 *   SERVER   - server connect/disconnect
 *   OPERSPY  - oper command usage (admin, info, links, motd, stats, trace,
 *              whois-on-oper, and operspy commands)
 *   OPERWALL - operwall messages broadcast by opers with oper:notice
 *
 * Only IRC operators may subscribe to events.  The subscription mask is
 * matched against a per-event subject (nick!user@host, channel name, or
 * server name) using glob patterns.
 *
 * This replaces legacy oper monitoring tools: sno_channelcreate,
 * sno_farconnect, sno_globalkline, sno_globalnickchange, sno_globaloper,
 * sno_routing (netjoin/netsplit), sno_whois, spy_admin_notice,
 * spy_info_notice, spy_links_notice, spy_motd_notice, spy_stats_notice,
 * spy_stats_p_notice, spy_trace_notice.
 */

#include "stdinc.h"
#include "client.h"
#include "channel.h"
#include "hash.h"
#include "hook.h"
#include "ircd.h"
#include "match.h"
#include "msg.h"
#include "modules.h"
#include "numeric.h"
#include "parse.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "s_serv.h"
#include "s_user.h"
#include "send.h"

static const char ircx_event_desc[] = "Provides IRCX EVENT command for oper event monitoring";

/* event type bits */
#define EVENT_CHANNEL	0x01
#define EVENT_MEMBER	0x02
#define EVENT_USER	0x04
#define EVENT_SERVER	0x08
#define EVENT_OPERSPY	0x10
#define EVENT_OPERWALL	0x20
#define EVENT_SNOMASK	0x40   /* all server notices via the snotice hook */
#define EVENT_ALL	(EVENT_CHANNEL | EVENT_MEMBER | EVENT_USER | EVENT_SERVER | EVENT_OPERSPY | EVENT_OPERWALL | EVENT_SNOMASK)

/*
 * Number of distinct event types (= highest set bit + 1 = log2(EVENT_SNOMASK) + 1).
 * Each slot corresponds to a single EVENT_* bit by bit-position:
 *   0 = CHANNEL, 1 = MEMBER, 2 = USER, 3 = SERVER,
 *   4 = OPERSPY, 5 = OPERWALL, 6 = SNOMASK
 */
#define EVENT_MAX_TYPES 7

/* Map an EVENT_* flag to its array index (bit position). */
static inline int
event_flag_idx(unsigned int flag)
{
	int idx = 0;
	while (flag > 1) { flag >>= 1; idx++; }
	return idx;
}

struct event_type_name {
	const char *name;
	unsigned int flag;
};

static const struct event_type_name event_types[] = {
	{ "CHANNEL",  EVENT_CHANNEL },
	{ "MEMBER",   EVENT_MEMBER },
	{ "OPERSPY",  EVENT_OPERSPY },
	{ "OPERWALL", EVENT_OPERWALL },
	{ "SNOMASK",  EVENT_SNOMASK },
	{ "USER",     EVENT_USER },
	{ "SERVER",   EVENT_SERVER },
	{ NULL, 0 }
};

static unsigned int
event_flag_from_name(const char *name)
{
	for (int i = 0; event_types[i].name != NULL; i++)
	{
		if (!op_strcasecmp(name, event_types[i].name))
			return event_types[i].flag;
	}
	return 0;
}

static const char *
event_name_from_flag(unsigned int flag)
{
	for (int i = 0; event_types[i].name != NULL; i++)
	{
		if (event_types[i].flag == flag)
			return event_types[i].name;
	}
	return "UNKNOWN";
}

/*
 * Per-client event subscription tracking.
 *
 * Each event type has its own subject-glob mask stored in masks[idx], where
 * idx = event_flag_idx(EVENT_*).  This allows, e.g.:
 *   EVENT ADD CHANNEL #foo*      — channel mask = "#foo*"
 *   EVENT ADD SNOMASK g          — snomask mask = "g"   (no clobbering)
 *   EVENT ADD USER *!*@*.eu.org  — user mask = "*!*@*.eu.org"
 */
struct event_sub {
	op_dlink_node node;
	struct Client *client;
	unsigned int events;		     /* bitmask of EVENT_* */
	char masks[EVENT_MAX_TYPES][256]; /* per-type subject globs, default * */
};

static op_dlink_list event_subscribers = { NULL, NULL, 0 };

/* Count servers and users reachable through server_p (recursive).
 * Sets FloodDone on each visited server to prevent double-counting.
 * Mirrors the helper in the old sno_routing module. */
static void
count_mark_downlinks(struct Client *server_p, int *pservcount, int *pusercount)
{
	SetFloodDone(server_p);
	(*pservcount)++;
	*pusercount += op_dlink_list_length(&server_p->serv->users);

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, server_p->serv->servers.head)
	{
		count_mark_downlinks(ptr->data, pservcount, pusercount);
	}
}

static struct event_sub *
find_event_sub(struct Client *client_p)
{
	op_dlink_node *iter;
	OP_DLINK_FOREACH(iter, event_subscribers.head)
	{
		struct event_sub *sub = iter->data;
		if (sub->client == client_p)
			return sub;
	}
	return NULL;
}

static struct event_sub *
get_or_create_event_sub(struct Client *client_p)
{
	struct event_sub *sub = find_event_sub(client_p);
	if (sub != NULL)
		return sub;

	sub = op_malloc(sizeof(*sub));
	sub->client = client_p;
	sub->events = 0;
	for (int _i = 0; _i < EVENT_MAX_TYPES; _i++)
		op_strlcpy(sub->masks[_i], "*", sizeof(sub->masks[_i]));
	op_dlinkAdd(sub, &sub->node, &event_subscribers);
	return sub;
}

static void
remove_event_sub(struct Client *client_p)
{
	struct event_sub *sub = find_event_sub(client_p);
	if (sub == NULL)
		return;

	op_dlinkDelete(&sub->node, &event_subscribers);
	op_free(sub);
}

/*
 * Dispatch an event notification to all subscribers of the given event type.
 * The subject is matched against each subscriber's mask with match().
 */
static void
dispatch_event_subj(unsigned int event_flag, const char *subject,
                    const char *fmt, ...)
{
	char buf[BUFSIZE];
	va_list args;

	va_start(args, fmt);
	vsnprintf(buf, sizeof(buf), fmt, args);
	va_end(args);

	op_dlink_node *iter;
	OP_DLINK_FOREACH(iter, event_subscribers.head)
	{
		struct event_sub *sub = iter->data;

		if (!(sub->events & event_flag))
			continue;

		if (!match(sub->masks[event_flag_idx(event_flag)], subject))
			continue;

		sendto_one_notice(sub->client, ":*** EVENT %s %s",
			event_name_from_flag(event_flag), buf);
	}
}

/*
 * DISPATCH_USER - build a nick!user@host subject and dispatch.
 * Used for USER and OPERSPY events where the subject is a user.
 */
#define DISPATCH_USER(flag_, client_, fmt_, ...) \
	do { \
		/* Use IRCD_RES_HOSTLEN (255) for host to give GCC enough headroom. \
		 * client->host is bounded by HOSTLEN (63) so no actual truncation. */ \
		char _subj[NICKLEN + 1 + USERLEN + 1 + IRCD_RES_HOSTLEN + 1]; \
		snprintf(_subj, sizeof(_subj), "%s!%s@%s", \
			(client_)->name, (client_)->username, (client_)->host); \
		dispatch_event_subj((flag_), _subj, (fmt_), ## __VA_ARGS__); \
	} while (0)

/*
 * format_umodes - convert a umode bitmask to a mode string like "+iow"
 */
static const char *
format_umodes(unsigned int umodes)
{
	static char buf[64];
	char *p = buf;

	*p++ = '+';
	for (int i = 0; i < 256; i++)
	{
		if (user_modes[i] && (umodes & user_modes[i]))
			*p++ = (char)i;
	}
	*p = '\0';
	return buf;
}

/* --- Hook handlers --- */

/* MEMBER event: channel join */
static void
h_event_channel_join(void *vdata)
{
	hook_data_channel_activity *data = vdata;
	struct Channel *chptr = data->chptr;
	struct Client *client_p = data->client;

	dispatch_event_subj(EVENT_MEMBER, chptr->chname,
		"JOIN %s %s!%s@%s",
		chptr->chname, client_p->name,
		client_p->username, client_p->host);
}

/* MEMBER event: channel part */
static void
h_event_channel_part(void *vdata)
{
	hook_data_channel_activity *data = vdata;
	struct Channel *chptr = data->chptr;
	struct Client *client_p = data->client;

	dispatch_event_subj(EVENT_MEMBER, chptr->chname,
		"PART %s %s!%s@%s",
		chptr->chname, client_p->name,
		client_p->username, client_p->host);
}

/* CHANNEL event: channel creation (first member joined as chanop) */
static void
h_event_channel_create(void *vdata)
{
	hook_data_channel_activity *data = vdata;
	struct Channel *chptr = data->chptr;
	struct Client *client_p = data->client;

	if (op_dlink_list_length(&chptr->members) == 1 &&
	    is_chanop(find_channel_membership(chptr, client_p)))
	{
		dispatch_event_subj(EVENT_CHANNEL, chptr->chname,
			"CREATE %s by %s!%s@%s",
			chptr->chname, client_p->name,
			client_p->username, client_p->host);
	}
}

/* CHANNEL event: channel burst during netjoin */
static void
h_event_burst_channel(void *vdata)
{
	hook_data_channel *data = vdata;
	struct Channel *chptr = data->chptr;

	dispatch_event_subj(EVENT_CHANNEL, chptr->chname,
		"BURST %s %lu",
		chptr->chname, (unsigned long)chptr->channelts);
}

/* USER event: local user connect */
static void
h_event_new_local_user(void *vdata)
{
	struct Client *source_p = vdata;

	DISPATCH_USER(EVENT_USER, source_p,
		"CONNECT %s!%s@%s [%s]",
		source_p->name, source_p->username,
		source_p->host, source_p->sockhost);
}

/*
 * USER event: remote user connect.
 * Mirrors sno_farconnect: only fires after the introducing server has sent
 * EOB, to avoid flooding during netjoins.
 */
static void
h_event_new_remote_user(void *vdata)
{
	struct Client *source_p = vdata;

	if (!HasSentEob(source_p->servptr))
		return;

	DISPATCH_USER(EVENT_USER, source_p,
		"CONNECT %s!%s@%s [%s] (remote via %s)",
		source_p->name, source_p->username,
		source_p->host, source_p->sockhost,
		source_p->servptr ? source_p->servptr->name : "?");
}

/*
 * USER event: client exit.
 * Detects kline/xline reasons (from sno_globalkline) and emits a separate
 * KLINE notice before the standard QUIT.  Remote exits are filtered by EOB
 * (from sno_farconnect) to suppress netjoin/netsplit noise.
 */
static void
h_event_client_exit(void *vdata)
{
	hook_data_client_exit *data = vdata;
	struct Client *target = data->target;
	const char *comment = data->comment ? data->comment : "";

	/* Netsplit: server disconnected.  Replaces sno_routing. */
	if (IsServer(target))
	{
		int s = 0, u = 0;
		const char *from = (data->from && IsClient(data->from))
				   ? data->from->name : NULL;
		count_mark_downlinks(target, &s, &u);
		if (HasSentEob(target))
			dispatch_event_subj(EVENT_SERVER, target->name,
				"NETSPLIT %s <-> %s (%dS %dC) %s%s%s%s",
				target->servptr ? target->servptr->name : "?",
				target->name, s, u,
				from ? "by " : "", from ? from : "",
				from ? ": " : "", comment);
		else
			dispatch_event_subj(EVENT_SERVER, target->name,
				"NETSPLIT %s <-> %s (during burst) %s%s%s%s",
				target->servptr ? target->servptr->name : "?",
				target->name,
				from ? "by " : "", from ? from : "",
				from ? ": " : "", comment);
		return;
	}

	if (!IsPerson(target))
		return;

	/* suppress remote exits during netjoins/netsplits */
	if (!MyConnect(target) && !HasSentEob(target->servptr))
		return;

	/* kline/xline detection */
	if (!strcmp(comment, "Bad user info"))
	{
		DISPATCH_USER(EVENT_USER, target,
			"KLINE %s!%s@%s :XLINE (%s)",
			target->name, target->username, target->host,
			target->servptr ? target->servptr->name : me.name);
	}
	else if ((ConfigFileEntry.kline_reason != NULL &&
	          !strcmp(comment, ConfigFileEntry.kline_reason)) ||
	         !strncmp(comment, "Temporary K-line ", 17) ||
	         !strncmp(comment, "Temporary D-line ", 17))
	{
		DISPATCH_USER(EVENT_USER, target,
			"KLINE %s!%s@%s :K/DLINE (%s)",
			target->name, target->username, target->host,
			target->servptr ? target->servptr->name : me.name);
	}

	DISPATCH_USER(EVENT_USER, target,
		"QUIT %s!%s@%s :%s",
		target->name, target->username, target->host,
		comment);
}

/*
 * USER event: umode change (excluding oper-up, which goes to h_event_oper).
 */
static void
h_event_umode_changed(void *vdata)
{
	hook_data_umode_changed *data = vdata;
	struct Client *source_p = data->client;

	/* oper-up is handled separately by h_event_oper */
	if (!(data->oldumodes & UMODE_OPER) && IsOper(source_p))
		return;

	{
		char newstr[64];
		char oldstr[64];
		op_strlcpy(newstr, format_umodes(source_p->umodes), sizeof(newstr));
		op_strlcpy(oldstr, format_umodes(data->oldumodes), sizeof(oldstr));
		DISPATCH_USER(EVENT_USER, source_p,
			"MODE %s %s (was %s)",
			source_p->name, newstr, oldstr);
	}
}

/*
 * USER event: oper-up (local or remote).
 * Mirrors sno_globaloper: remote oper-ups are suppressed until EOB.
 * Both hooks registered for umode_changed run back-to-back.
 */
static void
h_event_oper(void *vdata)
{
	hook_data_umode_changed *data = vdata;
	struct Client *source_p = data->client;

	if (!(data->oldumodes & UMODE_OPER) && IsOper(source_p))
	{
		if (!MyConnect(source_p) && !HasSentEob(source_p->servptr))
			return;

		DISPATCH_USER(EVENT_USER, source_p,
			"OPER %s!%s@%s (%s)",
			source_p->name, source_p->username, source_p->host,
			source_p->servptr ? source_p->servptr->name : me.name);
	}
}

/* SERVER event: server introduced */
static void
h_event_server_introduced(void *vdata)
{
	struct Client *source_p = vdata;

	dispatch_event_subj(EVENT_SERVER, source_p->name,
		"INTRODUCED %s :%s",
		source_p->name, source_p->info);
}

/* SERVER event: server end-of-burst / netjoin.
 * Replaces sno_routing: emits a NETJOIN event with server/user counts.
 * FloodDone guards against duplicate counts when EOB fires more than once. */
static void
h_event_server_eob(void *vdata)
{
	struct Client *source_p = vdata;
	int s = 0, u = 0;

	if (IsFloodDone(source_p))
	{
		dispatch_event_subj(EVENT_SERVER, source_p->name,
			"EOB %s", source_p->name);
		return;
	}

	count_mark_downlinks(source_p, &s, &u);
	dispatch_event_subj(EVENT_SERVER, source_p->name,
		"NETJOIN %s <-> %s (%dS %dC)",
		source_p->servptr ? source_p->servptr->name : "?",
		source_p->name, s, u);
}

/* USER event: local nick change */
static void
h_event_nick_change(void *vdata)
{
	hook_data *data = vdata;
	struct Client *source_p = data->client;
	const char *oldnick = data->arg1;
	const char *newnick = data->arg2;

	DISPATCH_USER(EVENT_USER, source_p,
		"NICK %s -> %s [%s@%s]",
		oldnick, newnick, source_p->username, source_p->host);
}

/* USER event: remote nick change (from sno_globalnickchange) */
static void
h_event_remote_nick_change(void *vdata)
{
	hook_data *data = vdata;
	struct Client *source_p = data->client;
	const char *oldnick = data->arg1;
	const char *newnick = data->arg2;

	DISPATCH_USER(EVENT_USER, source_p,
		"NICK %s -> %s [%s@%s] (remote via %s)",
		oldnick, newnick, source_p->username, source_p->host,
		source_p->servptr ? source_p->servptr->name : "?");
}

/*
 * MEMBER event: kick.
 * Registered at HOOK_LOWEST so we only fire after kick is confirmed approved.
 * Uses hook_data_channel_approval to access the kicked target (data->target).
 */
static void
h_event_channel_kick(void *vdata)
{
	hook_data_channel_approval *data = vdata;
	struct Channel *chptr = data->chptr;
	struct Client *source_p = data->client;
	struct Client *target_p = data->target;

	if (!data->approved)
		return;

	dispatch_event_subj(EVENT_MEMBER, chptr->chname,
		"KICK %s %s!%s@%s by %s!%s@%s",
		chptr->chname,
		target_p->name, target_p->username, target_p->host,
		source_p->name, source_p->username, source_p->host);
}

/* OPERSPY event: dispatched from report_operspy() via the operspy hook */
static void
h_event_operspy(void *vdata)
{
	hook_cdata *data = vdata;
	struct Client *source_p = data->client;
	const char *token = data->arg1;
	const char *arg = data->arg2;

	DISPATCH_USER(EVENT_OPERSPY, source_p,
		"OPERSPY %s!%s@%s %s %s",
		source_p->name, source_p->username, source_p->host,
		token ? token : "",
		arg ? arg : "");
}

/* OPERWALL event: dispatched from mo_operwall/ms_operwall via the operwall hook */
static void
h_event_operwall(void *vdata)
{
	hook_cdata *data = vdata;
	struct Client *source_p = data->client;
	const char *msg = data->arg1;

	DISPATCH_USER(EVENT_OPERWALL, source_p,
		"OPERWALL %s!%s@%s :%s",
		source_p->name, source_p->username, source_p->host,
		msg ? msg : "");
}

/*
 * OPERSPY event: non-oper performing WHOIS on an oper (from sno_whois).
 * Unlike sno_whois which notified the target oper, this dispatches to all
 * OPERSPY subscribers.
 */
static void
h_event_whois(void *vdata)
{
	hook_data_client *data = vdata;
	struct Client *source_p = data->client;
	struct Client *target_p = data->target;

	/* only fire when a non-oper WHOISes an oper */
	if (IsOperGeneral(source_p))
		return;
	if (!IsOperGeneral(target_p))
		return;

	DISPATCH_USER(EVENT_OPERSPY, source_p,
		"WHOIS %s!%s@%s on %s!%s@%s",
		source_p->name, source_p->username, source_p->host,
		target_p->name, target_p->username, target_p->host);
}

/* cleanup: remove subscription when subscriber disconnects */
static void
h_event_cleanup(void *vdata)
{
	hook_data_client_exit *data = vdata;
	remove_event_sub(data->target);
}

/*
 * Spy command handlers - merged from spy_* extension modules.
 * Fire on doing_admin, doing_info, doing_links, doing_motd, doing_stats_p
 * when any user invokes those commands.  All receive hook_data * with
 * client being the requesting user.
 */
#define MAKE_SPY_HANDLER(funcname_, label_) \
static void \
funcname_(void *vdata) \
{ \
	hook_data *data = vdata; \
	struct Client *source_p = data->client; \
	DISPATCH_USER(EVENT_OPERSPY, source_p, \
		label_ " %s!%s@%s [%s]", \
		source_p->name, source_p->username, source_p->host, \
		source_p->servptr->name); \
}

MAKE_SPY_HANDLER(h_event_spy_admin,   "ADMIN")
MAKE_SPY_HANDLER(h_event_spy_info,    "INFO")
MAKE_SPY_HANDLER(h_event_spy_links,   "LINKS")
MAKE_SPY_HANDLER(h_event_spy_motd,    "MOTD")
MAKE_SPY_HANDLER(h_event_spy_stats_p, "STATS_P")

/*
 * doing_stats receives hook_data_int:
 *   arg2 = statchar (cast to char)
 *   arg1 = target name (for L/l stats)
 */
static void
h_event_spy_stats(void *vdata)
{
	hook_data_int *data = vdata;
	struct Client *source_p = data->client;
	char statchar = (char)data->arg2;
	const char *name = data->arg1;

	if ((statchar == 'L' || statchar == 'l') && !EmptyString(name))
	{
		DISPATCH_USER(EVENT_OPERSPY, source_p,
			"STATS %c %s!%s@%s [%s] on %s",
			statchar,
			source_p->name, source_p->username, source_p->host,
			source_p->servptr->name, name);
	}
	else
	{
		DISPATCH_USER(EVENT_OPERSPY, source_p,
			"STATS %c %s!%s@%s [%s]",
			statchar,
			source_p->name, source_p->username, source_p->host,
			source_p->servptr->name);
	}
}

/*
 * doing_trace receives hook_data_client * with an optional target client.
 */
static void
h_event_spy_trace(void *vdata)
{
	hook_data_client *data = vdata;
	struct Client *source_p = data->client;

	if (data->target)
	{
		DISPATCH_USER(EVENT_OPERSPY, source_p,
			"TRACE %s!%s@%s [%s] on %s",
			source_p->name, source_p->username, source_p->host,
			source_p->servptr->name,
			data->target->name);
	}
	else
	{
		DISPATCH_USER(EVENT_OPERSPY, source_p,
			"TRACE %s!%s@%s [%s]",
			source_p->name, source_p->username, source_p->host,
			source_p->servptr->name);
	}
}

/*
 * SNOMASK event: dispatched whenever sendto_realops_snomask() is called.
 *
 * Subject for mask matching: single snomask letter (e.g. "g" for SNO_GENERAL).
 *
 *   EVENT ADD SNOMASK g     — only +g server notices
 *   EVENT ADD SNOMASK *     — all server notices (default)
 *
 * No manual user-mode snomask setup needed — subscribing to SNOMASK delivers
 * the notices independently of the oper's +s / snomask bits.
 *
 * Wire format: *** EVENT SNOMASK <letter> :<text>
 */
static void
h_event_snotice(void *vdata)
{
	hook_data_snotice *data = vdata;
	char subj[2] = { data->snoletter ? data->snoletter : '*', '\0' };

	/* dispatch_event_subj handles per-type mask lookup via event_flag_idx */
	dispatch_event_subj(EVENT_SNOMASK, subj, "%s :%s",
		subj, data->text ? data->text : "");
}

mapi_hfn_list_av1 ircx_event_hfnlist[] = {
	{ "channel_join",       (hookfn) h_event_channel_join, HOOK_NORMAL },
	{ "channel_part",       (hookfn) h_event_channel_part, HOOK_NORMAL },
	{ "channel_join",       (hookfn) h_event_channel_create, HOOK_NORMAL },
	{ "burst_channel",      (hookfn) h_event_burst_channel, HOOK_NORMAL },
	{ "new_local_user",     (hookfn) h_event_new_local_user, HOOK_NORMAL },
	{ "new_remote_user",    (hookfn) h_event_new_remote_user, HOOK_NORMAL },
	{ "client_exit",        (hookfn) h_event_client_exit, HOOK_NORMAL },
	{ "after_client_exit",  (hookfn) h_event_cleanup, HOOK_NORMAL },
	{ "umode_changed",      (hookfn) h_event_umode_changed, HOOK_NORMAL },
	{ "umode_changed",      (hookfn) h_event_oper, HOOK_NORMAL },
	{ "nick_change",        (hookfn) h_event_nick_change, HOOK_NORMAL },
	{ "remote_nick_change", (hookfn) h_event_remote_nick_change, HOOK_NORMAL },
	{ "can_kick",           (hookfn) h_event_channel_kick, HOOK_LOWEST },
	{ "server_introduced",  (hookfn) h_event_server_introduced, HOOK_NORMAL },
	{ "server_eob",         (hookfn) h_event_server_eob, HOOK_NORMAL },
	{ "operspy",            (hookfn) h_event_operspy, HOOK_NORMAL },
	{ "operwall",           (hookfn) h_event_operwall, HOOK_NORMAL },
	{ "doing_whois",        (hookfn) h_event_whois, HOOK_NORMAL },
	{ "doing_whois_global", (hookfn) h_event_whois, HOOK_NORMAL },
	{ "doing_admin",        (hookfn) h_event_spy_admin, HOOK_NORMAL },
	{ "doing_info",         (hookfn) h_event_spy_info, HOOK_NORMAL },
	{ "doing_links",        (hookfn) h_event_spy_links, HOOK_NORMAL },
	{ "doing_motd",         (hookfn) h_event_spy_motd, HOOK_NORMAL },
	{ "doing_stats",        (hookfn) h_event_spy_stats, HOOK_NORMAL },
	{ "doing_stats_p",      (hookfn) h_event_spy_stats_p, HOOK_NORMAL },
	{ "doing_trace",        (hookfn) h_event_spy_trace, HOOK_NORMAL },
	{ "snotice",            (hookfn) h_event_snotice,   HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

/* --- EVENT command handler --- */

static void
m_event(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	if (!IsOper(source_p))
	{
		sendto_one_numeric(source_p, ERR_NOPRIVILEGES, form_str(ERR_NOPRIVILEGES));
		return;
	}

	if (parc < 2 || !op_strcasecmp(parv[1], "LIST"))
	{
		/* EVENT LIST [<event>] */
		struct event_sub *sub = find_event_sub(source_p);

		if (parc >= 3)
		{
			unsigned int flag = event_flag_from_name(parv[2]);
			if (flag == 0)
			{
				sendto_one_numeric(source_p, ERR_NOSUCHEVENT,
					form_str(ERR_NOSUCHEVENT), parv[2]);
				return;
			}
			if (sub && (sub->events & flag))
			{
				sendto_one_numeric(source_p, RPL_EVENTLIST,
					form_str(RPL_EVENTLIST),
					event_name_from_flag(flag),
					sub->masks[event_flag_idx(flag)]);
			}
		}
		else if (sub)
		{
			for (int i = 0; event_types[i].name != NULL; i++)
			{
				if (sub->events & event_types[i].flag)
				{
					sendto_one_numeric(source_p, RPL_EVENTLIST,
						form_str(RPL_EVENTLIST),
						event_types[i].name,
						sub->masks[event_flag_idx(event_types[i].flag)]);
				}
			}
		}

		sendto_one_numeric(source_p, RPL_EVENTEND,
			form_str(RPL_EVENTEND));
		return;
	}

	if (!op_strcasecmp(parv[1], "ADD"))
	{
		if (parc < 3)
		{
			sendto_one(source_p, form_str(ERR_NEEDMOREPARAMS),
				me.name, source_p->name, "EVENT ADD");
			return;
		}

		unsigned int flag = event_flag_from_name(parv[2]);
		if (flag == 0)
		{
			sendto_one_numeric(source_p, ERR_NOSUCHEVENT,
				form_str(ERR_NOSUCHEVENT), parv[2]);
			return;
		}

		/* OPERSPY events require the oper:spy privilege */
		if ((flag & EVENT_OPERSPY) && !HasPrivilege(source_p, "oper:spy"))
		{
			sendto_one(source_p, form_str(ERR_NOPRIVS),
				me.name, source_p->name, "oper:spy");
			return;
		}

		/* OPERWALL events require the oper:notice privilege */
		if ((flag & EVENT_OPERWALL) && !HasPrivilege(source_p, "oper:notice"))
		{
			sendto_one(source_p, form_str(ERR_NOPRIVS),
				me.name, source_p->name, "oper:notice");
			return;
		}

		struct event_sub *sub = get_or_create_event_sub(source_p);

		if (sub->events & flag)
		{
			sendto_one_numeric(source_p, ERR_EVENTDUP,
				form_str(ERR_EVENTDUP), parv[2]);
			return;
		}

		sub->events |= flag;

		/* Store the mask in this type's private slot; default to "*". */
		{
			int _idx = event_flag_idx(flag);
			if (parc >= 4 && !EmptyString(parv[3]))
				op_strlcpy(sub->masks[_idx], parv[3],
				           sizeof(sub->masks[_idx]));
			else
				op_strlcpy(sub->masks[_idx], "*",
				           sizeof(sub->masks[_idx]));

			sendto_one_numeric(source_p, RPL_EVENTADD,
				form_str(RPL_EVENTADD), parv[2], sub->masks[_idx]);
		}
		return;
	}

	if (!op_strcasecmp(parv[1], "DELETE"))
	{
		if (parc < 3)
		{
			sendto_one(source_p, form_str(ERR_NEEDMOREPARAMS),
				me.name, source_p->name, "EVENT DELETE");
			return;
		}

		unsigned int flag = event_flag_from_name(parv[2]);
		if (flag == 0)
		{
			sendto_one_numeric(source_p, ERR_NOSUCHEVENT,
				form_str(ERR_NOSUCHEVENT), parv[2]);
			return;
		}

		struct event_sub *sub = find_event_sub(source_p);
		if (sub == NULL || !(sub->events & flag))
		{
			sendto_one_numeric(source_p, ERR_EVENTMIS,
				form_str(ERR_EVENTMIS), parv[2]);
			return;
		}

		sub->events &= ~flag;

		/* if no more subscriptions, clean up */
		if (sub->events == 0)
			remove_event_sub(source_p);

		sendto_one_notice(source_p, ":Event %s removed", parv[2]);
		return;
	}

	sendto_one(source_p, form_str(ERR_NEEDMOREPARAMS),
		me.name, source_p->name, "EVENT");
}

struct Message event_msgtab = {
	"EVENT", 0, 0, 0, 0,
	{mg_unreg, {m_event, 0}, mg_ignore, mg_ignore, mg_ignore, {m_event, 0}}
};

mapi_clist_av1 ircx_event_clist[] = { &event_msgtab, NULL };

static int
ircx_event_init(void)
{
	return 0;
}

static void
ircx_event_deinit(void)
{
	op_dlink_node *n, *tn;
	OP_DLINK_FOREACH_SAFE(n, tn, event_subscribers.head)
	{
		struct event_sub *sub = n->data;
		op_dlinkDelete(n, &event_subscribers);
		op_free(sub);
	}
}

DECLARE_MODULE_AV2(ircx_event, ircx_event_init, ircx_event_deinit,
	ircx_event_clist, NULL, ircx_event_hfnlist, NULL, NULL, ircx_event_desc);
