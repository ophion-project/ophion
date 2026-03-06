/* modules/m_services.c
 *   Copyright (C) 2005 Lee Hardy <lee -at- leeh.co.uk>
 *   Copyright (C) 2005 ircd-ratbox development team
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1.Redistributions of source code must retain the above copyright notice,
 *   this list of conditions and the following disclaimer.
 * 2.Redistributions in binary form must reproduce the above copyright
 *   notice, this list of conditions and the following disclaimer in the
 *   documentation and/or other materials provided with the distribution.
 * 3.The name of the author may not be used to endorse or promote products
 *   derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include "stdinc.h"
#include "send.h"
#include "channel.h"
#include "client.h"
#include "defaults.h"
#include "ircd.h"
#include "numeric.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "s_serv.h"
#include "hash.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "whowas.h"
#include "monitor.h"
#include "supported.h"

static const char services_desc[] = "Provides services daemon integration (SU, LOGIN, RSFNC, NICKDELAY)";

static int _modinit(void);
static void _moddeinit(void);
static void mark_services(void);
static void unmark_services(void);

static void me_su(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void me_login(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void me_rsfnc(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void me_nickdelay(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

static void h_svc_server_introduced(hook_data_client *);
static void h_svc_whois(hook_data_client *);
static void h_svc_stats(hook_data_int *);
static void h_svc_conf_read_start(void *);
static void h_svc_conf_read_end(void *);

struct Message su_msgtab = {
	"SU", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, mg_ignore, mg_ignore, {me_su, 2}, mg_ignore}
};
struct Message login_msgtab = {
	"LOGIN", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, mg_ignore, mg_ignore, {me_login, 2}, mg_ignore}
};
struct Message rsfnc_msgtab = {
	"RSFNC", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, mg_ignore, mg_ignore, {me_rsfnc, 4}, mg_ignore}
};
struct Message nickdelay_msgtab = {
	"NICKDELAY", 0, 0, 0, 0,
	{mg_unreg, mg_ignore, mg_ignore, mg_ignore, {me_nickdelay, 3}, mg_ignore}
};

mapi_clist_av1 services_clist[] = {
	&su_msgtab, &login_msgtab, &rsfnc_msgtab, &nickdelay_msgtab, NULL
};

mapi_hfn_list_av1 services_hfnlist[] = {
	{ "doing_stats",	(hookfn)h_svc_stats,		HOOK_NORMAL },
	{ "doing_whois",	(hookfn)h_svc_whois,		HOOK_NORMAL },
	{ "doing_whois_global",	(hookfn)h_svc_whois,		HOOK_NORMAL },
	{ "server_introduced",	(hookfn)h_svc_server_introduced, HOOK_NORMAL },
	{ "conf_read_start",	(hookfn)h_svc_conf_read_start,	HOOK_NORMAL },
	{ "conf_read_end",	(hookfn)h_svc_conf_read_end,	HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

DECLARE_MODULE_AV2(services, _modinit, _moddeinit, services_clist, NULL,
	services_hfnlist, NULL, NULL, services_desc);

static int
_modinit(void)
{
	mark_services();
	add_isupport("FNC", isupport_string, "");
	return 0;
}

static void
_moddeinit(void)
{
	delete_isupport("FNC");
	unmark_services();
}

/*
 * me_su
 *      parv[1] = target client UID/nick
 *      parv[2] = account name (empty string to log out)
 *
 * Sets the services account field on a user.  Only accepted from service servers.
 */
static void
me_su(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	struct Client *target_p;

	if (!(source_p->flags & FLAGS_SERVICE))
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"Non-service server %s attempting to execute services-only command SU",
			source_p->name);
		return;
	}

	target_p = find_client(parv[1]);
	if (target_p == NULL || !target_p->user)
		return;

	if (EmptyString(parv[2]))
	{
		target_p->user->suser[0] = '\0';
	}
	else
	{
		op_strlcpy(target_p->user->suser, parv[2],
			sizeof(target_p->user->suser));

		hook_data_account_login hdata = {
			.source_p     = target_p,
			.account_name = target_p->user->suser,
		};
		call_hook(h_account_login, &hdata);
	}

	sendto_common_channels_local_butone(target_p, CLICAP_ACCOUNT_NOTIFY, NOCAPS,
		":%s!%s@%s ACCOUNT %s",
		target_p->name, target_p->username, target_p->host,
		EmptyString(target_p->user->suser) ? "*" : target_p->user->suser);

	invalidate_bancache_user(target_p);
}

/*
 * me_login
 *      parv[1] = account name
 *
 * Stores the account name on the source user.  Sent server-to-server
 * during burst to propagate login information.
 */
static void
me_login(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	if (!IsPerson(source_p))
		return;

	op_strlcpy(source_p->user->suser, parv[1], sizeof(source_p->user->suser));

	if (!EmptyString(source_p->user->suser))
	{
		hook_data_account_login hdata = {
			.source_p     = source_p,
			.account_name = source_p->user->suser,
		};
		call_hook(h_account_login, &hdata);
	}

	sendto_common_channels_local_butone(source_p, CLICAP_ACCOUNT_NOTIFY, NOCAPS,
		":%s!%s@%s ACCOUNT %s",
		source_p->name, source_p->username, source_p->host,
		EmptyString(source_p->user->suser) ? "*" : source_p->user->suser);

	invalidate_bancache_user(source_p);
}

/*
 * me_rsfnc
 *      parv[1] = target client UID
 *      parv[2] = new nick
 *      parv[3] = new nick timestamp
 *      parv[4] = current nick timestamp (must match)
 *
 * Services-forced nick change.  Kills any colliding nick first, then
 * renames the target locally and broadcasts the change.
 */
static void
me_rsfnc(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	struct Client *target_p;
	struct Client *exist_p;
	time_t newts, curts;
	char note[NAMELEN + 10];

	if (!(source_p->flags & FLAGS_SERVICE))
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"Non-service server %s attempting to execute services-only command RSFNC",
			source_p->name);
		return;
	}

	target_p = find_person(parv[1]);
	if (target_p == NULL)
		return;

	if (!MyClient(target_p))
		return;

	if (!clean_nick(parv[2], 0, 1) || IsDigit(parv[2][0]))
		return;

	curts = atol(parv[4]);
	if (target_p->tsinfo != curts)
		return;

	exist_p = find_named_client(parv[2]);
	if (exist_p != NULL && exist_p != target_p)
	{
		char killbuf[BUFSIZE];

		if (MyClient(exist_p))
			sendto_one(exist_p, ":%s KILL %s :(Nickname regained by services)",
				me.name, exist_p->name);

		exist_p->flags |= FLAGS_KILLED;

		if (IsClient(exist_p))
		{
			kill_client_serv_butone(NULL, exist_p,
				"%s (Nickname regained by services)", me.name);
			sendto_realops_snomask(SNO_SKILL, L_ALL,
				"Nick collision due to services forced nick change on %s",
				parv[2]);
		}

		snprintf(killbuf, sizeof(killbuf),
			"Killed (%s (Nickname regained by services))", me.name);
		exit_client(NULL, exist_p, &me, killbuf);
	}

	newts = atol(parv[3]);
	if (newts < (op_current_time() - 900))
		newts = op_current_time() - 900;

	target_p->tsinfo = newts;
	monitor_signoff(target_p);
	invalidate_bancache_user(target_p);

	sendto_realops_snomask(SNO_NCHANGE, L_ALL,
		"Nick change: From %s to %s [%s@%s]",
		target_p->name, parv[2], target_p->username, target_p->host);

	sendto_common_channels_local(target_p, NOCAPS, NOCAPS, ":%s!%s@%s NICK :%s",
		target_p->name, target_p->username, target_p->host, parv[2]);

	whowas_add_history(target_p, 1);
	sendto_server(NULL, NULL, CAP_TS6, NOCAPS, ":%s NICK %s :%ld",
		use_id(target_p), parv[2], (long)target_p->tsinfo);

	del_from_client_hash(target_p->name, target_p);
	op_strlcpy(target_p->name, parv[2], NICKLEN);
	add_to_client_hash(target_p->name, target_p);

	monitor_signon(target_p);
	del_all_accepts(target_p);

	snprintf(note, sizeof(note), "Nick: %s", target_p->name);
	op_note(target_p->localClient->F, note);
}

/*
 * me_nickdelay
 *      parv[1] = duration in seconds (0 to remove the delay)
 *      parv[2] = nick
 *
 * Adds or removes a nick-delay entry, preventing the nick from being
 * used for the specified duration.
 */
static void
me_nickdelay(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	int duration;
	struct nd_entry *nd;

	if (!(source_p->flags & FLAGS_SERVICE))
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"Non-service server %s attempting to execute services-only command NICKDELAY",
			source_p->name);
		return;
	}

	duration = atoi(parv[1]);
	if (duration <= 0)
	{
		nd = op_dictionary_retrieve(nd_dict, parv[2]);
		if (nd != NULL)
			free_nd_entry(nd);
	}
	else
	{
		if (duration > 86400)
			duration = 86400;
		add_nd_entry(parv[2]);
		nd = op_dictionary_retrieve(nd_dict, parv[2]);
		if (nd != NULL)
			nd->expire = op_current_time() + duration;
	}
}

static void
h_svc_server_introduced(hook_data_client *hdata)
{
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, service_list.head)
	{
		if (!irccmp((const char *)ptr->data, hdata->target->name))
		{
			hdata->target->flags |= FLAGS_SERVICE;
			return;
		}
	}
}

static void
h_svc_whois(hook_data_client *data)
{
	char *acct = data->target->user->suser;

	if (EmptyString(acct))
		return;

	/* Skip leading digits: the suser field may encode both an ID and a name. */
	char *display = acct;
	while (IsDigit(*display))
		display++;
	if (*display == '\0')
		display = acct;

	sendto_one_numeric(data->client, RPL_WHOISLOGGEDIN,
		form_str(RPL_WHOISLOGGEDIN),
		data->target->name, display);
}

static void
h_svc_stats(hook_data_int *data)
{
	char statchar = (char)data->arg2;
	op_dlink_node *ptr;

	if (statchar == 'U' && IsOperGeneral(data->client))
	{
		OP_DLINK_FOREACH(ptr, service_list.head)
		{
			sendto_one_numeric(data->client, RPL_STATSULINE,
				form_str(RPL_STATSULINE),
				(const char *)ptr->data, "*", "*", "s");
		}
	}
}

static void
h_svc_conf_read_start(void *dummy)
{
	unmark_services();
}

static void
h_svc_conf_read_end(void *dummy)
{
	mark_services();
}

static void
unmark_services(void)
{
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, global_serv_list.head)
		((struct Client *)ptr->data)->flags &= ~FLAGS_SERVICE;
}

static void
mark_services(void)
{
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, service_list.head)
	{
		struct Client *target_p = find_server(NULL, (const char *)ptr->data);
		if (target_p)
			target_p->flags |= FLAGS_SERVICE;
	}
}
