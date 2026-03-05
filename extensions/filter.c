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
 * Spam filter using PCRE2 with JIT compilation.
 *
 * Operators add regex patterns via the SETFILTER command:
 *
 *   SETFILTER <check> NEW              -- begin a new pattern set
 *   SETFILTER <check> ADD <flags> :<pattern>
 *                                      -- add a pattern; flags = drop,kill,alarm
 *   SETFILTER <check> APPLY            -- compile and activate the pattern set
 *   SETFILTER <check> ABORT            -- discard the pending set
 *   SETFILTER <check> DROP             -- remove active filter database
 *   SETFILTER <check> ENABLE           -- re-enable filtering
 *   SETFILTER <check> DISABLE          -- temporarily disable filtering
 *
 * The <check> token must be identical across all commands in one NEW…APPLY run
 * to prevent interleaved runs from corrupting each other.
 *
 * Pattern flags (comma-separated, case-insensitive):
 *   drop   — silently drop the message
 *   kill   — disconnect the user
 *   alarm  — send an oper notice (SNO_GENERAL) without dropping
 *
 * Multiple flags may be combined: "drop,alarm"
 *
 * Unlike the old Hyperscan-based filter, patterns are plain PCRE2 regex
 * strings.  They are compiled with JIT at APPLY time directly on the server,
 * so no external tooling or binary blob uploads are required.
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

#define FILTER_NICK     0
#define FILTER_USER     0
#define FILTER_HOST     0

#define FILTER_EXIT_MSG "Connection closed"

static const char filter_desc[] = "Filter messages using PCRE2 regex patterns";

static void filter_msg_user(void *data);
static void filter_msg_channel(void *data);
static void filter_client_quit(void *data);
static void on_client_exit(void *data);

static void mo_setfilter(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void me_setfilter(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

/* -------------------------------------------------------------------------
 * Pattern database
 * ---------------------------------------------------------------------- */

#define ACT_DROP  (1 << 0)
#define ACT_KILL  (1 << 1)
#define ACT_ALARM (1 << 2)

static const char *cmdname[MESSAGE_TYPE_COUNT] = {
	[MESSAGE_TYPE_PRIVMSG] = "PRIVMSG",
	[MESSAGE_TYPE_NOTICE]  = "NOTICE",
	[MESSAGE_TYPE_PART]    = "PART",
};

struct filter_pattern {
	pcre2_code     *re;
	unsigned        actions;   /* ACT_* bitmask */
};

/* Active (compiled and in use) database. */
static struct filter_pattern *active_db      = NULL;
static int                    active_db_len  = 0;
static pcre2_match_data      *match_data     = NULL;

/* Pending (being built with NEW…ADD…APPLY) database. */
static struct filter_pattern *pending_db     = NULL;
static int                    pending_db_len = 0;

static int  filter_enable = 1;
static char check_str[21] = "";

enum filter_state {
	FILTER_EMPTY,
	FILTER_FILLING,
	FILTER_LOADED
};

static enum filter_state state = FILTER_EMPTY;

static unsigned filter_chmode, filter_umode;

/* -------------------------------------------------------------------------
 * Module hooks
 * ---------------------------------------------------------------------- */

mapi_hfn_list_av1 filter_hfnlist[] = {
	{ "privmsg_user",    (hookfn) filter_msg_user,    HOOK_NORMAL },
	{ "privmsg_channel", (hookfn) filter_msg_channel, HOOK_NORMAL },
	{ "client_quit",     (hookfn) filter_client_quit, HOOK_NORMAL },
	{ "client_exit",     (hookfn) on_client_exit,     HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

struct Message setfilter_msgtab = {
	"SETFILTER", 0, 0, 0, 0,
	{mg_unreg, mg_not_oper, mg_ignore, mg_ignore,
	 {me_setfilter, 2}, {mo_setfilter, 2}}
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
free_db(struct filter_pattern *db, int len)
{
	if (!db)
		return;
	for (int i = 0; i < len; i++)
		if (db[i].re)
			pcre2_code_free(db[i].re);
	op_free(db);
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

	if (match_data) {
		pcre2_match_data_free(match_data);
		match_data = NULL;
	}
	free_db(active_db,  active_db_len);
	free_db(pending_db, pending_db_len);
	active_db     = NULL; active_db_len  = 0;
	pending_db    = NULL; pending_db_len = 0;
}

mapi_clist_av1 filter_clist[] = { &setfilter_msgtab, NULL };

DECLARE_MODULE_AV2(filter, modinit, moddeinit, filter_clist, NULL,
                   filter_hfnlist, NULL, "0.5", filter_desc);

/* -------------------------------------------------------------------------
 * Flag parsing
 * ---------------------------------------------------------------------- */

/*
 * parse_flags — convert a comma-separated flag string to an ACT_* bitmask.
 * Returns -1 if any token is unrecognised.
 */
static int
parse_flags(const char *flags_str)
{
	unsigned actions = 0;
	char tmp[64];
	op_strlcpy(tmp, flags_str, sizeof tmp);

	for (char *tok = strtok(tmp, ","); tok != NULL; tok = strtok(NULL, ",")) {
		if      (!strcasecmp(tok, "drop"))  actions |= ACT_DROP;
		else if (!strcasecmp(tok, "kill"))  actions |= ACT_KILL;
		else if (!strcasecmp(tok, "alarm")) actions |= ACT_ALARM;
		else return -1;
	}
	return (int)actions;
}

/* -------------------------------------------------------------------------
 * SETFILTER command implementation
 * ---------------------------------------------------------------------- */

/*
 * setfilter — process one SETFILTER sub-command.
 *
 * Sub-commands:
 *   DISABLE / ENABLE
 *   NEW                   — begin collecting a new pattern set
 *   ADD <flags> :<pattern> — add one pattern to the pending set
 *   APPLY                 — compile the pending set and make it active
 *   ABORT                 — discard the pending set
 *   DROP                  — remove the active database
 *
 * Returns 0 on success, -1 on error (sets *error to a description).
 *
 * Note: for ADD, parv[0] = flags, parv[1] = pattern (split by caller).
 *       For all other sub-commands, data is the sub-command string.
 */
static int
setfilter(const char *check, const char *data, const char **error,
          const char *pattern_arg)
{
	if (error) *error = "unknown error";

	if (!strcasecmp(data, "disable")) {
		filter_enable = 0;
		sendto_realops_snomask(SNO_GENERAL, L_ALL | L_NETWIDE,
		                       "Filtering disabled.");
		return 0;
	}
	if (!strcasecmp(data, "enable")) {
		filter_enable = 1;
		sendto_realops_snomask(SNO_GENERAL, L_ALL | L_NETWIDE,
		                       "Filtering enabled.");
		return 0;
	}

	if (strlen(check) > sizeof check_str - 1) {
		if (error) *error = "check string too long";
		return -1;
	}

	if (!strcasecmp(data, "new")) {
		free_db(pending_db, pending_db_len);
		pending_db     = NULL;
		pending_db_len = 0;
		state = FILTER_FILLING;
		op_strlcpy(check_str, check, sizeof check_str);
		return 0;
	}

	if (!strcasecmp(data, "drop")) {
		if (!active_db) {
			if (error) *error = "no active database to drop";
			return -1;
		}
		if (match_data) {
			pcre2_match_data_free(match_data);
			match_data = NULL;
		}
		free_db(active_db, active_db_len);
		active_db    = NULL;
		active_db_len = 0;
		state = FILTER_EMPTY;
		return 0;
	}

	if (!strcasecmp(data, "abort")) {
		if (state != FILTER_FILLING) {
			if (error) *error = "not filling";
			return -1;
		}
		free_db(pending_db, pending_db_len);
		pending_db     = NULL;
		pending_db_len = 0;
		state = active_db ? FILTER_LOADED : FILTER_EMPTY;
		return 0;
	}

	/* Remaining commands require matching check string. */
	if (strcmp(check, check_str) != 0) {
		if (error) *error = "check strings don't match";
		return -1;
	}

	/* ADD <flags> :<pattern> */
	if (!strcasecmp(data, "add")) {
		if (state != FILTER_FILLING) {
			if (error) *error = "send \"new\" first";
			return -1;
		}
		if (!pattern_arg || !*pattern_arg) {
			if (error) *error = "ADD requires <flags> :<pattern>";
			return -1;
		}

		/* pattern_arg = "<flags> :<pattern>" split by caller into
		 * data="add", pattern_arg="<flags> :<pat>"                 */
		char flags_str[64];
		const char *pat_start;

		/* Find the colon-prefixed pattern. */
		const char *colon = strchr(pattern_arg, ':');
		if (!colon) {
			if (error) *error = "pattern must start with colon (ADD <flags> :<pat>)";
			return -1;
		}
		size_t flags_len = (size_t)(colon - pattern_arg);
		if (flags_len >= sizeof flags_str) flags_len = sizeof flags_str - 1;
		/* Trim trailing space from flags. */
		while (flags_len > 0 && pattern_arg[flags_len - 1] == ' ')
			flags_len--;
		memcpy(flags_str, pattern_arg, flags_len);
		flags_str[flags_len] = '\0';
		pat_start = colon + 1;

		int actions = parse_flags(flags_str);
		if (actions < 0) {
			if (error) *error = "unknown flag (use: drop, kill, alarm)";
			return -1;
		}
		if (!*pat_start) {
			if (error) *error = "empty pattern";
			return -1;
		}

		/* Compile the pattern with PCRE2. */
		int errcode;
		PCRE2_SIZE erroffset;
		pcre2_code *re = pcre2_compile(
		    (PCRE2_SPTR)pat_start, PCRE2_ZERO_TERMINATED,
		    PCRE2_CASELESS | PCRE2_UTF | PCRE2_UCP,
		    &errcode, &erroffset, NULL);
		if (!re) {
			PCRE2_UCHAR errbuf[256];
			pcre2_get_error_message(errcode, errbuf, sizeof errbuf);
			static char errmsg[512];
			snprintf(errmsg, sizeof errmsg,
			         "PCRE2 compile error at offset %zu: %s",
			         (size_t)erroffset, (char *)errbuf);
			if (error) *error = errmsg;
			return -1;
		}

		/* Request JIT compilation; non-fatal if unavailable. */
		pcre2_jit_compile(re, PCRE2_JIT_COMPLETE);

		pending_db = op_realloc(pending_db,
		    (pending_db_len + 1) * sizeof *pending_db);
		pending_db[pending_db_len].re      = re;
		pending_db[pending_db_len].actions = (unsigned)actions;
		pending_db_len++;
		return 0;
	}

	if (!strcasecmp(data, "apply")) {
		if (state != FILTER_FILLING) {
			if (error) *error = "nothing pending; send \"new\" and \"add\" first";
			return -1;
		}

		/* Allocate a match_data block large enough for any pattern in the set. */
		pcre2_match_data *new_md = NULL;
		if (pending_db_len > 0) {
			/* Use a generic block that can hold up to 20 capture groups. */
			new_md = pcre2_match_data_create(20, NULL);
			if (!new_md) {
				if (error) *error = "out of memory";
				return -1;
			}
		}

		if (match_data) {
			pcre2_match_data_free(match_data);
			match_data = NULL;
		}
		free_db(active_db, active_db_len);

		active_db     = pending_db;
		active_db_len = pending_db_len;
		match_data    = new_md;

		pending_db     = NULL;
		pending_db_len = 0;
		state = active_db_len > 0 ? FILTER_LOADED : FILTER_EMPTY;

		sendto_realops_snomask(SNO_GENERAL, L_ALL | L_NETWIDE,
		                       "New filters loaded (%d pattern%s).",
		                       active_db_len, active_db_len == 1 ? "" : "s");
		return 0;
	}

	if (error) *error = "unknown sub-command";
	return -1;
}

/* -------------------------------------------------------------------------
 * SETFILTER oper command
 * ---------------------------------------------------------------------- */

/*
 * mo_setfilter — oper-side SETFILTER handler.
 *
 *   SETFILTER <check> <sub-cmd> [<args>]
 *   SETFILTER <server-mask> <check> <sub-cmd> [<args>]
 */
static void
mo_setfilter(struct MsgBuf *msgbuf, struct Client *client_p,
             struct Client *source_p, int parc, const char **parv)
{
	if (!IsOperAdmin(source_p)) {
		sendto_one(source_p, form_str(ERR_NOPRIVS),
		           me.name, source_p->name, "admin");
		return;
	}

	int for_me      = 0;
	const char *check;
	const char *subcmd;
	const char *pattern_arg = NULL;

	if (parc >= 5 && match(parv[1], me.name)) {
		/* SETFILTER <mask> <check> <subcmd> [<args>] */
		for_me = 1;
		check      = parv[2];
		subcmd     = parv[3];
		pattern_arg = parc >= 5 ? parv[4] : NULL;
		sendto_match_servs(source_p, parv[1], CAP_ENCAP, NOCAPS,
		                   "ENCAP %s SETFILTER %s %s%s%s",
		                   parv[1], check, subcmd,
		                   pattern_arg ? " :" : "",
		                   pattern_arg ? pattern_arg : "");
	} else if (parc >= 3) {
		/* SETFILTER <check> <subcmd> [<args>] */
		for_me     = 1;
		check      = parv[1];
		subcmd     = parv[2];
		pattern_arg = parc >= 4 ? parv[3] : NULL;
	} else {
		sendto_one_notice(source_p,
		                  ":Usage: SETFILTER <check> <NEW|ADD <flags> :<pat>|APPLY|ABORT|DROP|ENABLE|DISABLE>");
		return;
	}

	if (for_me) {
		const char *error = NULL;
		int r = setfilter(check, subcmd, &error, pattern_arg);
		if (r)
			sendto_one_notice(source_p, ":SETFILTER failed: %s", error);
		else
			sendto_one_notice(source_p, ":SETFILTER ok");
	}
}

static void
me_setfilter(struct MsgBuf *msgbuf, struct Client *client_p,
             struct Client *source_p, int parc, const char **parv)
{
	if (!IsPerson(source_p))
		return;
	const char *error = NULL;
	/* parv[1]=check parv[2]=subcmd parv[3]=optional pattern */
	int r = setfilter(parv[1], parv[2], &error,
	                  parc >= 4 ? parv[3] : NULL);
	if (r)
		sendto_one_notice(source_p, ":SETFILTER failed: %s", error);
}

/* -------------------------------------------------------------------------
 * Message matching
 * ---------------------------------------------------------------------- */

static char check_buffer[2000];
static char clean_buffer[BUFSIZE];

static unsigned
match_message(const char *prefix,
              struct Client *source,
              const char *command,
              const char *target,
              const char *msg)
{
	if (!filter_enable || !active_db || !command || !match_data)
		return 0;

	int len = snprintf(check_buffer, sizeof check_buffer,
	                   "%s:%s!%s@%s#%c %s%s%s :%s",
	                   prefix,
#if FILTER_NICK
	                   source->name,
#else
	                   "*",
#endif
#if FILTER_USER
	                   source->username,
#else
	                   "*",
#endif
#if FILTER_HOST
	                   source->host,
#else
	                   "*",
#endif
	                   source->user && source->user->suser[0] != '\0' ? '1' : '0',
	                   command,
	                   target ? " " : "",
	                   target ? target : "",
	                   msg);
	if (len <= 0)
		return 0;

	unsigned result = 0;
	for (int i = 0; i < active_db_len; i++) {
		int rc = pcre2_jit_match(active_db[i].re,
		                         (PCRE2_SPTR)check_buffer, (PCRE2_SIZE)len,
		                         0, 0, match_data, NULL);
		if (rc >= 0)
			result |= active_db[i].actions;
	}
	return result;
}

/* -------------------------------------------------------------------------
 * Hook handlers
 * ---------------------------------------------------------------------- */

void
filter_msg_user(void *data_)
{
	hook_data_privmsg_user *data = data_;
	struct Client *s = data->source_p;
	if (!MyClient(s))
		return;
	if (IsOper(s) || IsOper(data->target_p))
		return;
	if (data->target_p->umodes & filter_umode)
		return;

	op_strlcpy(clean_buffer, data->text, sizeof clean_buffer);
	strip_colour(clean_buffer);
	strip_unprintable(clean_buffer);

	unsigned r = match_message("0", s, cmdname[data->msgtype], "0", data->text) |
	             match_message("1", s, cmdname[data->msgtype], "0", clean_buffer);

	if (r & ACT_DROP) {
		if (data->msgtype == MESSAGE_TYPE_PRIVMSG)
			sendto_one_numeric(s, ERR_CANNOTSENDTOCHAN,
			                   form_str(ERR_CANNOTSENDTOCHAN),
			                   data->target_p->name);
		data->approved = 1;
	}
	if (r & ACT_ALARM)
		sendto_realops_snomask(SNO_GENERAL, L_ALL | L_NETWIDE,
		                       "FILTER: %s!%s@%s [%s]",
		                       s->name, s->username, s->host, s->sockhost);
	if (r & ACT_KILL) {
		data->approved = 1;
		exit_client(NULL, s, s, FILTER_EXIT_MSG);
	}
}

void
filter_msg_channel(void *data_)
{
	hook_data_privmsg_channel *data = data_;
	struct Client *s = data->source_p;
	if (!MyClient(s))
		return;
	if (IsOper(s))
		return;
	if (data->chptr->mode.mode & filter_chmode)
		return;

	op_strlcpy(clean_buffer, data->text, sizeof clean_buffer);
	strip_colour(clean_buffer);
	strip_unprintable(clean_buffer);

	unsigned r = match_message("0", s, cmdname[data->msgtype],
	                           data->chptr->chname, data->text) |
	             match_message("1", s, cmdname[data->msgtype],
	                           data->chptr->chname, clean_buffer);

	if (r & ACT_DROP) {
		if (data->msgtype == MESSAGE_TYPE_PRIVMSG)
			sendto_one_numeric(s, ERR_CANNOTSENDTOCHAN,
			                   form_str(ERR_CANNOTSENDTOCHAN),
			                   data->chptr->chname);
		data->approved = 1;
	}
	if (r & ACT_ALARM)
		sendto_realops_snomask(SNO_GENERAL, L_ALL | L_NETWIDE,
		                       "FILTER: %s!%s@%s [%s]",
		                       s->name, s->username, s->host, s->sockhost);
	if (r & ACT_KILL) {
		data->approved = 1;
		exit_client(NULL, s, s, FILTER_EXIT_MSG);
	}
}

void
filter_client_quit(void *data_)
{
	hook_data_client_quit *data = data_;
	struct Client *s = data->client;
	if (IsOper(s))
		return;

	op_strlcpy(clean_buffer, data->orig_reason, sizeof clean_buffer);
	strip_colour(clean_buffer);
	strip_unprintable(clean_buffer);

	unsigned r = match_message("0", s, "QUIT", NULL, data->orig_reason) |
	             match_message("1", s, "QUIT", NULL, clean_buffer);

	if (r & ACT_DROP)
		data->reason = NULL;
	if (r & ACT_ALARM)
		sendto_realops_snomask(SNO_GENERAL, L_ALL | L_NETWIDE,
		                       "FILTER: %s!%s@%s [%s]",
		                       s->name, s->username, s->host, s->sockhost);
	/* ACT_KILL is ignored for quit messages. */
}

void
on_client_exit(void *data_)
{
	/* If we see a netsplit, abort the current FILTER_FILLING attempt. */
	hook_data_client_exit *data = data_;
	if (!IsServer(data->target))
		return;
	if (state == FILTER_FILLING) {
		free_db(pending_db, pending_db_len);
		pending_db     = NULL;
		pending_db_len = 0;
		state = active_db ? FILTER_LOADED : FILTER_EMPTY;
	}
}

