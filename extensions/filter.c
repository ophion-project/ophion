/*
 *  ircd-ratbox: A slightly useful ircd.
 *  filter.c: Drop messages we don't like
 *
 *  Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 *  Copyright (C) 1996-2002 Hybrid Development Team
 *  Copyright (C) 2002-2005 ircd-ratbox development team
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307
 *  USA
 *
 *  $Id$
 */

/*
 * SETFILTER — operator-controlled PCRE2 pattern filter
 *
 * Patterns are managed through a transactional update cycle:
 *
 *   SETFILTER <token> NEW                 begin collecting a new pattern set
 *   SETFILTER <token> ADD <flags> :<pat>  append one PCRE2 pattern
 *   SETFILTER <token> APPLY               compile & atomically swap to active
 *   SETFILTER <token> ABORT               discard the pending set
 *
 * Other operations on the active set:
 *
 *   SETFILTER <token> DROP                clear and remove the active database
 *   SETFILTER <token> REMOVE <id>         remove one active pattern by ID
 *   SETFILTER <token> LIST                list all active patterns with IDs
 *   SETFILTER <token> STATUS              show enabled/disabled state and counts
 *   SETFILTER <token> ENABLE              resume filtering
 *   SETFILTER <token> DISABLE             pause filtering
 *
 * Remote operation:
 *   SETFILTER <server-mask> <token> <sub-cmd> [<args>]
 *   (forwarded via ENCAP to matching servers)
 *
 * Pattern flags (comma-separated, case-insensitive):
 *   drop   — silently discard the message
 *   kill   — disconnect the originating user
 *   alarm  — send an SNO_GENERAL notice (may be combined with drop/kill)
 *
 * Patterns are compiled as PCRE2 UTF-8 regexes with JIT at APPLY time.
 * No external tooling or binary blobs are required.
 *
 * Match string format (both raw and colour-stripped forms are tested):
 *
 *   <form>:<nick>!<user>@<host>#<svc> <CMD> [<target>] :<message>
 *
 *   form   — "0" = raw original, "1" = colour/ctrl stripped
 *   nick   — sender's nick (or "*" when FILTER_NICK is 0)
 *   user   — sender's username (or "*" when FILTER_USER is 0)
 *   host   — sender's hostname (or "*" when FILTER_HOST is 0)
 *   svc    — "1" if user has a services account, "0" otherwise
 *
 * Module-defined user mode: +u  (set by user to exempt themselves)
 * Module-defined channel mode: +u  (set on channel to exempt it)
 *
 * The <token> concurrency guard must match across all commands in one
 * NEW…APPLY run.  A server-split aborts any in-progress fill automatically.
 */

#include "stdinc.h"
#include "channel.h"
#include "client.h"
#include "chmode.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "send.h"
#include "s_newconf.h"
#include "s_serv.h"
#include "s_user.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "operhash.h"
#include "inline/stringops.h"
#include "msgbuf.h"

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

/* -------------------------------------------------------------------------
 * Compile-time knobs: set to 1 to include that field in match strings.
 * Disabling reduces false positives from nick/user/host-based evasion.
 * ---------------------------------------------------------------------- */

#define FILTER_NICK  0
#define FILTER_USER  0
#define FILTER_HOST  0

/* Exit message shown to a killed user. */
#define FILTER_EXIT_MSG  "Connection closed"

/* Maximum length of the <token> concurrency guard. */
#define FILTER_TOKEN_MAX  32

/* Number of PCRE2 capture slots to reserve per match_data block. */
#define FILTER_CAPTURE_SLOTS  8

static const char filter_desc[] = "PCRE2 pattern filter with JIT compilation";

/* -------------------------------------------------------------------------
 * Pattern actions
 * ---------------------------------------------------------------------- */

#define ACT_DROP   (1u << 0)   /* discard the message silently */
#define ACT_KILL   (1u << 1)   /* disconnect the user */
#define ACT_ALARM  (1u << 2)   /* send an SNO_GENERAL oper notice */

/* -------------------------------------------------------------------------
 * Pattern database
 * ---------------------------------------------------------------------- */

struct filter_pattern {
	pcre2_code  *re;       /* compiled PCRE2 regex                      */
	char        *expr;     /* original pattern string (for LIST output)  */
	unsigned     actions;  /* ACT_* bitmask                              */
	unsigned     id;       /* sequential pattern ID (1-based)            */
};

struct filter_db {
	struct filter_pattern *pats;   /* heap array of patterns              */
	int                    len;    /* number of valid entries             */
	pcre2_match_data      *md;     /* shared match_data for this db       */
};

/* Active (in-use) and pending (being assembled) databases. */
static struct filter_db active  = { NULL, 0, NULL };
static struct filter_db pending = { NULL, 0, NULL };

/* Next pattern ID to assign (shared between active and pending to ensure
 * IDs remain monotonically increasing and are never reused within a session). */
static unsigned next_id = 1;

/* Global enable flag: 0 = filtering paused, 1 = filtering active. */
static int filter_enabled = 1;

/* Concurrency guard token for the current NEW…APPLY transaction. */
static char filter_token[FILTER_TOKEN_MAX + 1] = "";

/* Module-allocated user/channel mode bits. */
static unsigned filter_umode;
static unsigned filter_chmode;

/* Fill-cycle state. */
enum fill_state { FS_IDLE, FS_FILLING };
static enum fill_state fill_state = FS_IDLE;

/* -------------------------------------------------------------------------
 * Command name table (for match strings)
 * ---------------------------------------------------------------------- */

static const char *cmdname[MESSAGE_TYPE_COUNT] = {
	[MESSAGE_TYPE_PRIVMSG] = "PRIVMSG",
	[MESSAGE_TYPE_NOTICE]  = "NOTICE",
	[MESSAGE_TYPE_PART]    = "PART",
};

/* -------------------------------------------------------------------------
 * Forward declarations
 * ---------------------------------------------------------------------- */

static void filter_msg_user(void *);
static void filter_msg_channel(void *);
static void filter_client_quit(void *);
static void filter_client_exit(void *);
static void mo_setfilter(struct MsgBuf *, struct Client *, struct Client *,
                         int, const char **);
static void me_setfilter(struct MsgBuf *, struct Client *, struct Client *,
                         int, const char **);

/* -------------------------------------------------------------------------
 * Module glue
 * ---------------------------------------------------------------------- */

mapi_hfn_list_av1 filter_hfnlist[] = {
	{ "privmsg_user",    (hookfn)filter_msg_user,    HOOK_NORMAL },
	{ "privmsg_channel", (hookfn)filter_msg_channel, HOOK_NORMAL },
	{ "client_quit",     (hookfn)filter_client_quit, HOOK_NORMAL },
	{ "client_exit",     (hookfn)filter_client_exit, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

struct Message setfilter_msgtab = {
	"SETFILTER", 0, 0, 0, 0,
	{ mg_unreg, mg_not_oper, mg_ignore, mg_ignore,
	  { me_setfilter, 2 }, { mo_setfilter, 2 } }
};

static int
modinit(void)
{
	filter_umode  = user_modes['u'] = find_umode_slot();
	construct_umodebuf();
	filter_chmode = cflag_add('u', chm_simple);
	return 0;
}

static void
db_free(struct filter_db *db)
{
	if (db->md) {
		pcre2_match_data_free(db->md);
		db->md = NULL;
	}
	for (int i = 0; i < db->len; i++) {
		pcre2_code_free(db->pats[i].re);
		op_free(db->pats[i].expr);
	}
	op_free(db->pats);
	db->pats = NULL;
	db->len  = 0;
}

static void
moddeinit(void)
{
	if (filter_umode) {
		user_modes['u'] = 0;
		construct_umodebuf();
	}
	if (filter_chmode)
		cflag_orphan('u');

	db_free(&active);
	db_free(&pending);
	fill_state = FS_IDLE;
}

mapi_clist_av1 filter_clist[] = { &setfilter_msgtab, NULL };

DECLARE_MODULE_AV2(filter, modinit, moddeinit, filter_clist, NULL,
                   filter_hfnlist, NULL, "0.6", filter_desc);

/* -------------------------------------------------------------------------
 * Flag helpers
 * ---------------------------------------------------------------------- */

/*
 * parse_flags — convert a comma-separated flag string into an ACT_* bitmask.
 * Returns -1 and writes a description to *errmsg on failure.
 */
static int
parse_flags(const char *str, const char **errmsg)
{
	unsigned actions = 0;
	char     tmp[64];
	op_strlcpy(tmp, str, sizeof tmp);

	char *strtok_state;
	for (char *tok = strtok_r(tmp, ",", &strtok_state); tok; tok = strtok_r(NULL, ",", &strtok_state)) {
		if      (!strcasecmp(tok, "drop"))  actions |= ACT_DROP;
		else if (!strcasecmp(tok, "kill"))  actions |= ACT_KILL;
		else if (!strcasecmp(tok, "alarm")) actions |= ACT_ALARM;
		else {
			if (errmsg)
				*errmsg = "unknown flag — valid flags: drop, kill, alarm";
			return -1;
		}
	}
	return (int)actions;
}

/* flags_str — render an ACT_* bitmask into a static human-readable string. */
static const char *
flags_str(unsigned actions)
{
	static char buf[32];
	buf[0] = '\0';
	if (actions & ACT_DROP)  op_strlcat(buf, "drop,",  sizeof buf);
	if (actions & ACT_KILL)  op_strlcat(buf, "kill,",  sizeof buf);
	if (actions & ACT_ALARM) op_strlcat(buf, "alarm,", sizeof buf);
	size_t len = strlen(buf);
	if (len > 0) buf[len - 1] = '\0'; /* strip trailing comma */
	return buf[0] ? buf : "none";
}

/* -------------------------------------------------------------------------
 * SETFILTER sub-command handlers
 * Each returns 0 on success, -1 on error (sets *errmsg).
 * ---------------------------------------------------------------------- */

static int
cmd_enable(const char **errmsg __attribute__((unused)))
{
	filter_enabled = 1;
	sendto_realops_snomask(SNO_GENERAL, L_ALL | L_NETWIDE,
	                       "FILTER: filtering enabled.");
	return 0;
}

static int
cmd_disable(const char **errmsg __attribute__((unused)))
{
	filter_enabled = 0;
	sendto_realops_snomask(SNO_GENERAL, L_ALL | L_NETWIDE,
	                       "FILTER: filtering disabled.");
	return 0;
}

static int
cmd_status(struct Client *source_p,
           const char **errmsg __attribute__((unused)))
{
	sendto_one_notice(source_p,
	    ":FILTER: %s, %d active pattern%s, fill %s%s",
	    filter_enabled ? "enabled" : "DISABLED",
	    active.len, active.len == 1 ? "" : "s",
	    fill_state == FS_FILLING ? "in progress" : "idle",
	    fill_state == FS_FILLING ? " (use APPLY or ABORT)" : "");
	return 0;
}

static int
cmd_list(struct Client *source_p,
         const char **errmsg __attribute__((unused)))
{
	if (active.len == 0) {
		sendto_one_notice(source_p, ":FILTER: no active patterns.");
		return 0;
	}
	sendto_one_notice(source_p, ":FILTER: %d active pattern%s:",
	                  active.len, active.len == 1 ? "" : "s");
	for (int i = 0; i < active.len; i++) {
		sendto_one_notice(source_p, ":[%3u] %-16s  %s",
		    active.pats[i].id,
		    flags_str(active.pats[i].actions),
		    active.pats[i].expr);
	}
	return 0;
}

static int
cmd_new(const char *token, const char **errmsg)
{
	if (strlen(token) > FILTER_TOKEN_MAX) {
		if (errmsg) *errmsg = "token too long";
		return -1;
	}
	db_free(&pending);
	fill_state = FS_FILLING;
	op_strlcpy(filter_token, token, sizeof filter_token);
	return 0;
}

static int
cmd_abort(const char **errmsg)
{
	if (fill_state != FS_FILLING) {
		if (errmsg) *errmsg = "not in a fill cycle; use NEW first";
		return -1;
	}
	db_free(&pending);
	fill_state = FS_IDLE;
	return 0;
}

static int
cmd_drop(const char **errmsg)
{
	if (!active.pats) {
		if (errmsg) *errmsg = "no active database to drop";
		return -1;
	}
	db_free(&active);
	sendto_realops_snomask(SNO_GENERAL, L_ALL | L_NETWIDE,
	                       "FILTER: active pattern database removed.");
	return 0;
}

static int
cmd_add(const char *arg, const char **errmsg)
{
	if (fill_state != FS_FILLING) {
		if (errmsg) *errmsg = "not in a fill cycle; send NEW first";
		return -1;
	}
	if (!arg || !*arg) {
		if (errmsg) *errmsg = "ADD requires: <flags> :<pattern>";
		return -1;
	}

	/* arg = "<flags> :<pattern>" */
	const char *colon = strchr(arg, ':');
	if (!colon) {
		if (errmsg) *errmsg = "pattern must be colon-prefixed: ADD <flags> :<pattern>";
		return -1;
	}

	/* Extract flags (everything before the colon, trimming trailing space). */
	char flags_buf[64];
	size_t flen = (size_t)(colon - arg);
	while (flen > 0 && arg[flen - 1] == ' ')
		flen--;
	if (flen >= sizeof flags_buf) flen = sizeof flags_buf - 1;
	memcpy(flags_buf, arg, flen);
	flags_buf[flen] = '\0';

	const char *pat = colon + 1;
	if (!*pat) {
		if (errmsg) *errmsg = "empty pattern";
		return -1;
	}

	int actions = parse_flags(flags_buf, errmsg);
	if (actions < 0)
		return -1;

	/* Compile with PCRE2 (UTF-8, case-insensitive, Unicode properties). */
	int         errcode;
	PCRE2_SIZE  erroffset;
	pcre2_code *re = pcre2_compile(
	    (PCRE2_SPTR)pat, PCRE2_ZERO_TERMINATED,
	    PCRE2_CASELESS | PCRE2_UTF | PCRE2_UCP,
	    &errcode, &erroffset, NULL);
	if (!re) {
		PCRE2_UCHAR pcre_errbuf[256];
		pcre2_get_error_message(errcode, pcre_errbuf, sizeof pcre_errbuf);
		/* Static buffer is safe: ircd is single-threaded. */
		static char errmsg_buf[512];
		snprintf(errmsg_buf, sizeof errmsg_buf,
		         "PCRE2 compile error at offset %zu: %s",
		         (size_t)erroffset, (const char *)pcre_errbuf);
		if (errmsg) *errmsg = errmsg_buf;
		return -1;
	}

	/* JIT optimisation; non-fatal on platforms that do not support it. */
	pcre2_jit_compile(re, PCRE2_JIT_COMPLETE);

	pending.pats = op_realloc(pending.pats,
	    (size_t)(pending.len + 1) * sizeof *pending.pats);
	pending.pats[pending.len] = (struct filter_pattern){
		.re      = re,
		.expr    = op_strdup(pat),
		.actions = (unsigned)actions,
		.id      = next_id++,
	};
	pending.len++;
	return 0;
}

static int
cmd_apply(struct Client *source_p, const char **errmsg)
{
	if (fill_state != FS_FILLING) {
		if (errmsg) *errmsg = "nothing pending; use NEW and ADD first";
		return -1;
	}

	/* Allocate a shared match_data block for the incoming set. */
	pcre2_match_data *new_md = NULL;
	if (pending.len > 0) {
		new_md = pcre2_match_data_create(FILTER_CAPTURE_SLOTS, NULL);
		if (!new_md) {
			if (errmsg) *errmsg = "out of memory allocating match data";
			return -1;
		}
	}
	pending.md = new_md;

	/* Atomically swap pending → active. */
	db_free(&active);
	active     = pending;
	pending    = (struct filter_db){ NULL, 0, NULL };
	fill_state = FS_IDLE;

	sendto_realops_snomask(SNO_GENERAL, L_ALL | L_NETWIDE,
	                       "FILTER: %d pattern%s loaded by %s.",
	                       active.len, active.len == 1 ? "" : "s",
	                       source_p->name);
	return 0;
}

static int
cmd_remove(const char *arg, struct Client *source_p, const char **errmsg)
{
	if (!arg || !*arg) {
		if (errmsg) *errmsg = "REMOVE requires a pattern ID";
		return -1;
	}

	char *end;
	unsigned long id = strtoul(arg, &end, 10);
	if (*end != '\0' || id == 0) {
		if (errmsg) *errmsg = "pattern ID must be a positive integer";
		return -1;
	}

	for (int i = 0; i < active.len; i++) {
		if (active.pats[i].id != (unsigned)id)
			continue;
		/* Found it: free and compact. */
		pcre2_code_free(active.pats[i].re);
		op_free(active.pats[i].expr);
		int remaining = active.len - i - 1;
		if (remaining > 0)
			memmove(&active.pats[i], &active.pats[i + 1],
			        (size_t)remaining * sizeof *active.pats);
		active.len--;
		sendto_one_notice(source_p,
		    ":FILTER: removed pattern %lu (%d remaining).",
		    id, active.len);
		/* Recreate match_data in case the slot count matters. */
		if (active.md) {
			pcre2_match_data_free(active.md);
			active.md = active.len > 0
			    ? pcre2_match_data_create(FILTER_CAPTURE_SLOTS, NULL)
			    : NULL;
		}
		return 0;
	}

	if (errmsg) *errmsg = "pattern ID not found";
	return -1;
}

/* -------------------------------------------------------------------------
 * SETFILTER dispatch
 * ---------------------------------------------------------------------- */

/*
 * do_setfilter — execute a single SETFILTER sub-command.
 *
 * source_p   — the requesting client (for LIST/STATUS/REMOVE output)
 * token      — concurrency guard token
 * subcmd     — sub-command string
 * arg        — optional argument (flags+pattern for ADD, ID for REMOVE)
 * errmsg     — out: human-readable error if return is -1
 */
static int
do_setfilter(struct Client *source_p,
             const char *token, const char *subcmd, const char *arg,
             const char **errmsg)
{
	if (errmsg) *errmsg = "unknown error";

	/* Commands that do not need token matching. */
	if (!strcasecmp(subcmd, "enable"))  return cmd_enable(errmsg);
	if (!strcasecmp(subcmd, "disable")) return cmd_disable(errmsg);
	if (!strcasecmp(subcmd, "status"))  return cmd_status(source_p, errmsg);
	if (!strcasecmp(subcmd, "list"))    return cmd_list(source_p, errmsg);
	if (!strcasecmp(subcmd, "new"))     return cmd_new(token, errmsg);

	/* DROP and ABORT do not require token matching. */
	if (!strcasecmp(subcmd, "drop"))    return cmd_drop(errmsg);
	if (!strcasecmp(subcmd, "abort"))   return cmd_abort(errmsg);

	/* ADD, APPLY, and REMOVE require a matching token. */
	if (strcmp(token, filter_token) != 0) {
		if (errmsg) *errmsg = "token mismatch (use the same token as NEW)";
		return -1;
	}

	if (!strcasecmp(subcmd, "add"))    return cmd_add(arg, errmsg);
	if (!strcasecmp(subcmd, "apply"))  return cmd_apply(source_p, errmsg);
	if (!strcasecmp(subcmd, "remove")) return cmd_remove(arg, source_p, errmsg);

	if (errmsg) *errmsg = "unknown sub-command";
	return -1;
}

/* -------------------------------------------------------------------------
 * SETFILTER oper handler (mo_setfilter)
 *
 * Syntax:
 *   SETFILTER <token> <subcmd> [<arg>]
 *   SETFILTER <server-mask> <token> <subcmd> [<arg>]
 * ---------------------------------------------------------------------- */

static void
mo_setfilter(struct MsgBuf *msgbuf __attribute__((unused)),
             struct Client *client_p __attribute__((unused)),
             struct Client *source_p, int parc, const char **parv)
{
	if (!IsOperAdmin(source_p)) {
		sendto_one(source_p, form_str(ERR_NOPRIVS),
		           me.name, source_p->name, "admin");
		return;
	}

	const char *token, *subcmd, *arg = NULL;

	if (parc >= 4 && match(parv[1], me.name)) {
		/* Remote form: SETFILTER <mask> <token> <subcmd> [<arg>] */
		token  = parv[2];
		subcmd = parv[3];
		arg    = parc >= 5 ? parv[4] : NULL;
		sendto_match_servs(source_p, parv[1], CAP_ENCAP, NOCAPS,
		                   "ENCAP %s SETFILTER %s %s%s%s",
		                   parv[1], token, subcmd,
		                   arg ? " :" : "",
		                   arg ? arg  : "");
	} else if (parc >= 3) {
		/* Local form: SETFILTER <token> <subcmd> [<arg>] */
		token  = parv[1];
		subcmd = parv[2];
		arg    = parc >= 4 ? parv[3] : NULL;
	} else {
		sendto_one_notice(source_p,
		    ":Usage: SETFILTER <token> "
		    "<NEW|ADD <flags> :<pat>|APPLY|ABORT|DROP|REMOVE <id>|LIST|STATUS|ENABLE|DISABLE>");
		return;
	}

	const char *errmsg = NULL;
	if (do_setfilter(source_p, token, subcmd, arg, &errmsg) == 0)
		sendto_one_notice(source_p, ":SETFILTER: ok");
	else
		sendto_one_notice(source_p, ":SETFILTER: error — %s", errmsg);
}

/* -------------------------------------------------------------------------
 * SETFILTER server handler (me_setfilter, received via ENCAP)
 * ---------------------------------------------------------------------- */

static void
me_setfilter(struct MsgBuf *msgbuf __attribute__((unused)),
             struct Client *client_p __attribute__((unused)),
             struct Client *source_p, int parc, const char **parv)
{
	if (!IsPerson(source_p))
		return;
	/* parv[1]=token parv[2]=subcmd parv[3]=optional arg */
	const char *errmsg = NULL;
	if (do_setfilter(source_p, parv[1], parv[2],
	                 parc >= 4 ? parv[3] : NULL, &errmsg) != 0)
		sendto_one_notice(source_p, ":SETFILTER: error — %s", errmsg);
}

/* -------------------------------------------------------------------------
 * Pattern matching
 * ---------------------------------------------------------------------- */

/*
 * match_text — run the active pattern set against one message text.
 *
 * Returns the ORed ACT_* flags of all matching patterns, and sets
 * *match_id to the ID of the first matching pattern (for alarm messages).
 */
static unsigned
match_text(const char *subject, size_t sublen, unsigned *match_id)
{
	unsigned result = 0;
	for (int i = 0; i < active.len; i++) {
		int rc = pcre2_jit_match(active.pats[i].re,
		                         (PCRE2_SPTR)subject, (PCRE2_SIZE)sublen,
		                         0, 0, active.md, NULL);
		if (rc >= 0) {
			if (result == 0 && match_id)
				*match_id = active.pats[i].id;
			result |= active.pats[i].actions;
		}
	}
	return result;
}

/*
 * build_subject — write the match string for one message into *buf.
 *
 * Format:  <form>:<nick>!<user>@<host>#<svc> <CMD> [<target>] :<text>
 *
 * Compile-time knobs FILTER_NICK/USER/HOST control whether real values
 * or wildcards ("*") are substituted for those fields.
 *
 * Returns the byte count written (excluding NUL), or 0 on error.
 */
static size_t
build_subject(char *buf, size_t buflen,
              const char *form,
              struct Client *source,
              const char *command,
              const char *target,
              const char *msg)
{
	const char *nick = FILTER_NICK ? source->name     : "*";
	const char *user = FILTER_USER ? source->username : "*";
	const char *host = FILTER_HOST ? source->host     : "*";
	char        svc  = (source->user && source->user->suser[0]) ? '1' : '0';

	int n = snprintf(buf, buflen, "%s:%s!%s@%s#%c %s%s%s :%s",
	                 form, nick, user, host, svc,
	                 command,
	                 target ? " " : "",
	                 target ? target : "",
	                 msg);
	return (n > 0) ? (size_t)n : 0;
}

/*
 * check_message — test both raw and cleaned message text.
 *
 * Writes the ID of the first matching pattern to *first_match_id.
 * Returns ORed ACT_* flags.
 */
static unsigned
check_message(struct Client *source,
              const char *command,
              const char *target,
              const char *raw_text,
              unsigned *first_match_id)
{
	/* Static buffers are safe in single-threaded ircd. */
	static char subj[2048];
	static char clean[BUFSIZE];

	if (!filter_enabled || !active.pats || !active.md || !command)
		return 0;

	unsigned result   = 0;
	unsigned match_id = 0;

	/* Raw form ("0:…"). */
	size_t len = build_subject(subj, sizeof subj,
	                           "0", source, command, target, raw_text);
	if (len)
		result |= match_text(subj, len, &match_id);

	/* Colour/control-stripped form ("1:…"). */
	op_strlcpy(clean, raw_text, sizeof clean);
	strip_colour(clean);
	strip_unprintable(clean);
	len = build_subject(subj, sizeof subj,
	                    "1", source, command, target, clean);
	if (len)
		result |= match_text(subj, len, result ? NULL : &match_id);

	if (first_match_id)
		*first_match_id = match_id;
	return result;
}

/* -------------------------------------------------------------------------
 * Action helpers
 * ---------------------------------------------------------------------- */

static void
send_alarm(struct Client *source_p, const char *command,
           const char *target, unsigned match_id)
{
	sendto_realops_snomask(SNO_GENERAL, L_ALL | L_NETWIDE,
	                       "FILTER#%u: %s!%s@%s [%s] %s%s%s",
	                       match_id,
	                       source_p->name,
	                       source_p->username,
	                       source_p->host,
	                       source_p->sockhost,
	                       command,
	                       target ? " " : "",
	                       target ? target : "");
}

/* -------------------------------------------------------------------------
 * Hook handlers
 * ---------------------------------------------------------------------- */

static void
filter_msg_user(void *data_)
{
	hook_data_privmsg_user *data = data_;
	struct Client *s = data->source_p;

	if (!MyClient(s))
		return;
	if (IsOper(s) || IsOper(data->target_p))
		return;
	/* User mode +u: exempt this user from filtering. */
	if (s->umodes & filter_umode)
		return;

	unsigned match_id = 0;
	unsigned r = check_message(s, cmdname[data->msgtype],
	                            NULL, data->text, &match_id);
	if (!r)
		return;

	if (r & ACT_ALARM)
		send_alarm(s, cmdname[data->msgtype],
		           data->target_p->name, match_id);
	if (r & ACT_DROP) {
		if (data->msgtype == MESSAGE_TYPE_PRIVMSG)
			sendto_one_numeric(s, ERR_CANNOTSENDTOCHAN,
			                   form_str(ERR_CANNOTSENDTOCHAN),
			                   data->target_p->name);
		data->approved = 1;
	}
	if (r & ACT_KILL) {
		data->approved = 1;
		exit_client(NULL, s, s, FILTER_EXIT_MSG);
	}
}

static void
filter_msg_channel(void *data_)
{
	hook_data_privmsg_channel *data = data_;
	struct Client *s = data->source_p;

	if (!MyClient(s))
		return;
	if (IsOper(s))
		return;
	/* Channel mode +u: exempt this channel from filtering. */
	if (data->chptr->mode.mode & filter_chmode)
		return;

	unsigned match_id = 0;
	unsigned r = check_message(s, cmdname[data->msgtype],
	                            data->chptr->chname, data->text, &match_id);
	if (!r)
		return;

	if (r & ACT_ALARM)
		send_alarm(s, cmdname[data->msgtype],
		           data->chptr->chname, match_id);
	if (r & ACT_DROP) {
		if (data->msgtype == MESSAGE_TYPE_PRIVMSG)
			sendto_one_numeric(s, ERR_CANNOTSENDTOCHAN,
			                   form_str(ERR_CANNOTSENDTOCHAN),
			                   data->chptr->chname);
		data->approved = 1;
	}
	if (r & ACT_KILL) {
		data->approved = 1;
		exit_client(NULL, s, s, FILTER_EXIT_MSG);
	}
}

static void
filter_client_quit(void *data_)
{
	hook_data_client_quit *data = data_;
	struct Client *s = data->client;

	if (IsOper(s))
		return;

	unsigned match_id = 0;
	unsigned r = check_message(s, "QUIT", NULL,
	                            data->orig_reason, &match_id);
	if (!r)
		return;

	if (r & ACT_ALARM)
		send_alarm(s, "QUIT", NULL, match_id);
	if (r & ACT_DROP)
		data->reason = NULL;
	/* ACT_KILL is silently ignored for quit messages. */
}

static void
filter_client_exit(void *data_)
{
	/*
	 * On server-split: abort any in-progress fill to prevent a partial
	 * pattern set from being inadvertently applied after reconnection.
	 */
	hook_data_client_exit *data = data_;
	if (!IsServer(data->target))
		return;
	if (fill_state == FS_FILLING) {
		db_free(&pending);
		fill_state = FS_IDLE;
		sendto_realops_snomask(SNO_GENERAL, L_ALL | L_NETWIDE,
		                       "FILTER: pending fill aborted due to server split.");
	}
}
