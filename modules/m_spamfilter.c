/*
 * modules/m_spamfilter.c — Content-based spam filtering for Ophion IRC
 * Copyright (c) 2026 ophion development team
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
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

/*
 * OVERVIEW
 * --------
 * This module provides content-based spam filtering that improves on
 * traditional (UnrealIRCd-style) spam filters in several ways:
 *
 *   SCORING — each rule contributes a score; a message is only acted upon
 *   when the sum of all matching rules reaches a configurable threshold.
 *   This dramatically reduces false positives: one marginally suspicious
 *   keyword alone cannot trigger a block, but several partial hits together
 *   will.
 *
 *   REGEX — rules can use full POSIX extended regular expressions (case-
 *   insensitive by default) in addition to simple glob wildcards.
 *
 *   GRADUATED ACTIONS — four levels of response:
 *     warn  — notify opers but let the message through
 *     block — silently drop the message, tell the sender it was rejected
 *     kill  — disconnect the sender with the filter reason
 *     kline — add a one-hour temporary K-line and disconnect the sender
 *
 *   TARGET CONTROL — filter channel messages, private messages, notices,
 *   or all of the above independently.
 *
 *   EXEMPTIONS — operators and/or services-authenticated users can be
 *   excluded from filtering globally.
 *
 *   REHASH-SAFE — all config-file rules are torn down and rebuilt on each
 *   REHASH so the running config always reflects the file on disk.
 *
 *   RUNTIME MANAGEMENT — operators can add, delete, and list rules at
 *   runtime using the SPAMFILTER IRC command without touching ircd.conf.
 *   Runtime rules persist until the server restarts or are explicitly
 *   removed; they are NOT affected by REHASH.
 *
 * CONFIGURATION
 * -------------
 * Global settings and static rules are defined in ircd.conf.  A block
 * that omits the 'match' directive is a settings-only block; it adjusts
 * the global threshold and exemption flags but adds no rule.  Multiple
 * blocks may appear; rules are evaluated in the order they appear.
 *
 *   spamfilter {
 *       threshold          = 100;   // score needed to fire (default: 100)
 *       exempt_opers       = yes;   // skip filter for opers  (default: yes)
 *       exempt_registered  = no;    // skip filter for authed (default: no)
 *   };
 *
 *   spamfilter {
 *       match  = "*://example*";     // pattern (required to create a rule)
 *       type   = glob;              // glob | regex              (default: glob)
 *       target = channel;           // channel|private|notice|all(default: all)
 *       action = block;             // warn|block|kill|kline     (default: block)
 *       reason = "URL spam is not permitted.";
 *       score  = 100;               // contribution to threshold (default: 100)
 *   };
 *
 * See doc/spamfilter.md for the full reference and examples.
 *
 * RUNTIME OPERATOR COMMANDS
 * -------------------------
 * IRC operators can manage rules at runtime without a REHASH:
 *
 *   SPAMFILTER LIST
 *       List all active rules (both config-file and runtime).
 *
 *   SPAMFILTER ADD <type> <target> <action> <match> [:<reason>]
 *       Add a new runtime rule.  Score defaults to 100.
 *       type   : glob | regex
 *       target : channel | private | notice | all
 *       action : warn | block | kill | kline
 *       match  : the pattern (glob wildcard or POSIX ERE)
 *       reason : optional human-readable reason (trailing parameter)
 *
 *       Example:
 *         SPAMFILTER ADD glob all block *buy-crypto* :No crypto spam
 *
 *   SPAMFILTER DEL <match>
 *       Delete all runtime rules whose pattern exactly matches <match>.
 *       Config-file (static) rules cannot be deleted at runtime.
 *
 *   SPAMFILTER CLEAR
 *       Remove all runtime rules.  Config-file rules are unaffected.
 */

#include "stdinc.h"
#include <regex.h>
#include <string.h>
#include "client.h"
#include "channel.h"
#include "hook.h"
#include "ircd.h"
#include "logger.h"
#include "match.h"
#include "modules.h"
#include "msg.h"
#include "newconf.h"
#include "numeric.h"
#include "parse.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "s_serv.h"
#include "send.h"

/* -------------------------------------------------------------------------
 * Constants
 * ---------------------------------------------------------------------- */

/* Pattern type */
#define SF_TYPE_GLOB    0
#define SF_TYPE_REGEX   1

/* Target bitmasks */
#define SF_TARGET_CHANNEL  0x01
#define SF_TARGET_PRIVATE  0x02
#define SF_TARGET_NOTICE   0x04
#define SF_TARGET_ALL      (SF_TARGET_CHANNEL | SF_TARGET_PRIVATE | SF_TARGET_NOTICE)

/* Actions ordered by severity (higher index = more severe) */
#define SF_ACTION_WARN   0
#define SF_ACTION_BLOCK  1
#define SF_ACTION_KILL   2
#define SF_ACTION_KLINE  3

/* -------------------------------------------------------------------------
 * Rule structure
 *
 * Each rule is stored in a doubly-linked list.  The op_dlink_node is
 * embedded directly in the struct (not heap-allocated separately), so
 * to remove a rule from the list use op_dlinkDelete(&r->node, list) and
 * then op_free(r) — never op_dlinkDestroy() on an embedded node.
 * ---------------------------------------------------------------------- */

struct sf_rule {
	char    *match;          /* raw pattern string (for listing / matching) */
	int      type;           /* SF_TYPE_GLOB or SF_TYPE_REGEX */
	regex_t  regex;          /* compiled regex (only valid when regex_compiled) */
	int      regex_compiled; /* non-zero once regex has been compiled */
	int      target;         /* SF_TARGET_* bitmask */
	int      action;         /* SF_ACTION_* */
	char    *reason;         /* human-readable reason shown to sender/opers */
	int      score;          /* contribution to per-message score accumulator */
	bool     runtime;        /* true = added via SPAMFILTER command (not REHASH-safe) */
	op_dlink_node node;
};

/* -------------------------------------------------------------------------
 * Module-level state
 * ---------------------------------------------------------------------- */

/* All rules (both config-file and runtime) live in one list. */
static op_dlink_list sf_rules;

/* Global settings — reset and rebuilt from config each REHASH. */
static int  sf_threshold         = 100;
static bool sf_exempt_opers      = true;
static bool sf_exempt_registered = false;

/* Per-block parser accumulator — reset in sf_conf_begin(). */
static char *yy_sf_match    = NULL;
static char *yy_sf_reason   = NULL;
static int   yy_sf_type     = SF_TYPE_GLOB;
static int   yy_sf_target   = SF_TARGET_ALL;
static int   yy_sf_action   = SF_ACTION_BLOCK;
static int   yy_sf_score    = 100;
static bool  yy_sf_has_rule = false;   /* true once a 'match' directive is seen */

/* -------------------------------------------------------------------------
 * String tables (for config parsing and display)
 * ---------------------------------------------------------------------- */

static const char *
sf_action_name(int action)
{
	switch(action) {
	case SF_ACTION_WARN:  return "warn";
	case SF_ACTION_BLOCK: return "block";
	case SF_ACTION_KILL:  return "kill";
	case SF_ACTION_KLINE: return "kline";
	default:              return "unknown";
	}
}

static const char *
sf_type_name(int type)
{
	return (type == SF_TYPE_REGEX) ? "regex" : "glob";
}

static const char *
sf_target_name(int target)
{
	switch(target) {
	case SF_TARGET_CHANNEL: return "channel";
	case SF_TARGET_PRIVATE: return "private";
	case SF_TARGET_NOTICE:  return "notice";
	case SF_TARGET_ALL:     return "all";
	default:                return "unknown";
	}
}

/* -------------------------------------------------------------------------
 * Rule lifecycle helpers
 * ---------------------------------------------------------------------- */

/* Free a rule struct and all its heap-allocated fields. */
static void
sf_free_rule(struct sf_rule *r)
{
	if(r->regex_compiled)
		regfree(&r->regex);
	op_free(r->match);
	op_free(r->reason);
	op_free(r);
}

/*
 * Compile a regex pattern into r->regex.  Strips a leading "(?i)" prefix
 * if present (PCRE syntax not supported by POSIX ERE; REG_ICASE is applied
 * unconditionally so the prefix is redundant).
 *
 * Returns 0 on success, -1 on error (error message written via errbuf_out).
 */
static int
sf_compile_regex(struct sf_rule *r, char *errbuf_out, size_t errbuf_sz)
{
	const char *pattern = r->match;

	/* Strip PCRE-style case-insensitive prefix if present. */
	if(strncmp(pattern, "(?i)", 4) == 0)
		pattern += 4;

	int err = regcomp(&r->regex, pattern,
			  REG_EXTENDED | REG_ICASE | REG_NOSUB);
	if(err) {
		if(errbuf_out)
			regerror(err, &r->regex, errbuf_out, errbuf_sz);
		return -1;
	}
	r->regex_compiled = 1;
	return 0;
}

/*
 * Allocate and fully initialise a new rule struct.  On success, the rule
 * is ready to be inserted into sf_rules; on failure (bad regex) NULL is
 * returned and an error is reported via errbuf_out.
 */
static struct sf_rule *
sf_make_rule(const char *match, int type, int target, int action,
	     int score, const char *reason, bool runtime,
	     char *errbuf_out, size_t errbuf_sz)
{
	struct sf_rule *r = op_malloc(sizeof *r);
	memset(r, 0, sizeof *r);

	r->match   = op_strdup(match);
	r->reason  = reason ? op_strdup(reason) : NULL;
	r->type    = type;
	r->target  = target;
	r->action  = action;
	r->score   = score;
	r->runtime = runtime;

	if(type == SF_TYPE_REGEX) {
		if(sf_compile_regex(r, errbuf_out, errbuf_sz) != 0) {
			sf_free_rule(r);
			return NULL;
		}
	}
	return r;
}

/*
 * Remove and free all config-file (non-runtime) rules.
 * Called at the start of each config read so REHASH rebuilds them fresh.
 * Runtime rules are intentionally left untouched.
 */
static void
sf_clear_conf_rules(void)
{
	op_dlink_node *ptr, *nptr;
	OP_DLINK_FOREACH_SAFE(ptr, nptr, sf_rules.head) {
		struct sf_rule *r = ptr->data;
		if(!r->runtime) {
			op_dlinkDelete(ptr, &sf_rules);
			sf_free_rule(r);
		}
	}
	/* Reset global settings to defaults; conf will override as needed. */
	sf_threshold         = 100;
	sf_exempt_opers      = true;
	sf_exempt_registered = false;
}

/*
 * Remove and free all runtime rules.
 * Called by "SPAMFILTER CLEAR" and at module unload.
 */
static void
sf_clear_runtime_rules(void)
{
	op_dlink_node *ptr, *nptr;
	OP_DLINK_FOREACH_SAFE(ptr, nptr, sf_rules.head) {
		struct sf_rule *r = ptr->data;
		if(r->runtime) {
			op_dlinkDelete(ptr, &sf_rules);
			sf_free_rule(r);
		}
	}
}

/* Remove and free every rule (both conf and runtime). Used at unload. */
static void
sf_clear_all_rules(void)
{
	op_dlink_node *ptr, *nptr;
	OP_DLINK_FOREACH_SAFE(ptr, nptr, sf_rules.head) {
		struct sf_rule *r = ptr->data;
		op_dlinkDelete(ptr, &sf_rules);
		sf_free_rule(r);
	}
}

/* -------------------------------------------------------------------------
 * Config block handlers
 * ---------------------------------------------------------------------- */

static int
sf_conf_begin(struct TopConf *tc)
{
	op_free(yy_sf_match);  yy_sf_match  = NULL;
	op_free(yy_sf_reason); yy_sf_reason = NULL;
	yy_sf_type     = SF_TYPE_GLOB;
	yy_sf_target   = SF_TARGET_ALL;
	yy_sf_action   = SF_ACTION_BLOCK;
	yy_sf_score    = 100;
	yy_sf_has_rule = false;
	return 0;
}

static int
sf_conf_end(struct TopConf *tc)
{
	/* Blocks without 'match' only adjust global settings; no rule is created. */
	if(!yy_sf_has_rule)
		return 0;

	struct sf_rule *r = op_malloc(sizeof *r);
	memset(r, 0, sizeof *r);

	/* Transfer ownership of the accumulated yy_ strings into the rule. */
	r->match   = yy_sf_match;  yy_sf_match  = NULL;
	r->reason  = yy_sf_reason; yy_sf_reason = NULL;
	r->type    = yy_sf_type;
	r->target  = yy_sf_target;
	r->action  = yy_sf_action;
	r->score   = yy_sf_score;
	r->runtime = false;

	if(r->type == SF_TYPE_REGEX) {
		char errbuf[256];
		if(sf_compile_regex(r, errbuf, sizeof errbuf) != 0) {
			conf_report_error("spamfilter: bad regex \"%s\": %s",
					  r->match, errbuf);
			sf_free_rule(r);
			return -1;
		}
	}

	op_dlinkAddTail(r, &r->node, &sf_rules);
	return 0;
}

static void
sf_conf_set_match(void *data)
{
	op_free(yy_sf_match);
	yy_sf_match    = op_strdup(data);
	yy_sf_has_rule = true;
}

static void
sf_conf_set_type(void *data)
{
	const char *s = data;
	if(irccmp(s, "glob") == 0)
		yy_sf_type = SF_TYPE_GLOB;
	else if(irccmp(s, "regex") == 0)
		yy_sf_type = SF_TYPE_REGEX;
	else
		conf_report_error("spamfilter: unknown type '%s' "
				  "(expected: glob, regex)", s);
}

static void
sf_conf_set_target(void *data)
{
	const char *s = data;
	if(irccmp(s, "channel") == 0)
		yy_sf_target = SF_TARGET_CHANNEL;
	else if(irccmp(s, "private") == 0)
		yy_sf_target = SF_TARGET_PRIVATE;
	else if(irccmp(s, "notice") == 0)
		yy_sf_target = SF_TARGET_NOTICE;
	else if(irccmp(s, "all") == 0)
		yy_sf_target = SF_TARGET_ALL;
	else
		conf_report_error("spamfilter: unknown target '%s' "
				  "(expected: channel, private, notice, all)", s);
}

static void
sf_conf_set_action(void *data)
{
	const char *s = data;
	if(irccmp(s, "warn") == 0)
		yy_sf_action = SF_ACTION_WARN;
	else if(irccmp(s, "block") == 0)
		yy_sf_action = SF_ACTION_BLOCK;
	else if(irccmp(s, "kill") == 0)
		yy_sf_action = SF_ACTION_KILL;
	else if(irccmp(s, "kline") == 0)
		yy_sf_action = SF_ACTION_KLINE;
	else
		conf_report_error("spamfilter: unknown action '%s' "
				  "(expected: warn, block, kill, kline)", s);
}

static void
sf_conf_set_reason(void *data)
{
	op_free(yy_sf_reason);
	yy_sf_reason = op_strdup(data);
}

static void
sf_conf_set_score(void *data)
{
	int v = *(int *)data;
	if(v < 1 || v > 10000) {
		conf_report_error("spamfilter: score %d out of range [1,10000]; "
				  "using 100", v);
		v = 100;
	}
	yy_sf_score = v;
}

static void
sf_conf_set_threshold(void *data)
{
	int v = *(int *)data;
	if(v < 1) {
		conf_report_error("spamfilter: threshold must be >= 1; "
				  "using 100");
		v = 100;
	}
	sf_threshold = v;
}

static void
sf_conf_set_exempt_opers(void *data)
{
	sf_exempt_opers = *(int *)data != 0;
}

static void
sf_conf_set_exempt_registered(void *data)
{
	sf_exempt_registered = *(int *)data != 0;
}

/* Config directive descriptor table */
static struct ConfEntry sf_conf_table[] = {
	{ "match",             CF_QSTRING, sf_conf_set_match,             0, NULL },
	{ "type",              CF_STRING,  sf_conf_set_type,              0, NULL },
	{ "target",            CF_STRING,  sf_conf_set_target,            0, NULL },
	{ "action",            CF_STRING,  sf_conf_set_action,            0, NULL },
	{ "reason",            CF_QSTRING, sf_conf_set_reason,            0, NULL },
	{ "score",             CF_INT,     sf_conf_set_score,             0, NULL },
	{ "threshold",         CF_INT,     sf_conf_set_threshold,         0, NULL },
	{ "exempt_opers",      CF_YESNO,   sf_conf_set_exempt_opers,      0, NULL },
	{ "exempt_registered", CF_YESNO,   sf_conf_set_exempt_registered, 0, NULL },
	{ "\0", 0, NULL, 0, NULL }
};

/* -------------------------------------------------------------------------
 * Core: evaluate a message against all rules.
 *
 * Iterates over the rule list accumulating a score for each matching rule.
 * If the total score meets or exceeds sf_threshold, returns the
 * highest-severity action encountered; otherwise returns -1 (clean).
 *
 * On a match, *reason_out is set to the reason string of the highest-
 * severity matching rule (may be NULL).
 * ---------------------------------------------------------------------- */

static int
sf_check(struct Client *source_p, const char *text, int target_flag,
	 const char **reason_out)
{
	/* Apply global exemptions before evaluating any rules. */
	if(sf_exempt_opers && IsOper(source_p))
		return -1;

	if(sf_exempt_registered
	   && source_p->user
	   && !EmptyString(source_p->user->suser))
		return -1;

	int   total_score    = 0;
	int   highest_action = -1;
	const char *reason   = NULL;

	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, sf_rules.head) {
		struct sf_rule *r = ptr->data;

		if(!(r->target & target_flag))
			continue;

		bool hit = false;
		if(r->type == SF_TYPE_GLOB)
			hit = match(r->match, text) != 0;
		else if(r->regex_compiled)
			hit = regexec(&r->regex, text, 0, NULL, 0) == 0;

		if(!hit)
			continue;

		total_score += r->score;
		if(r->action > highest_action) {
			highest_action = r->action;
			reason = r->reason;
		}
	}

	if(total_score < sf_threshold)
		return -1;

	if(reason_out)
		*reason_out = reason ? reason : "Spam filter";
	return highest_action;
}

/* -------------------------------------------------------------------------
 * Enforce an action against a sender.
 *
 * For warn and block, opers are notified.  The actual blocking (setting
 * data->approved) is done by the hook caller so that it precedes any
 * exit_client() call here.
 * ---------------------------------------------------------------------- */

static void
sf_enforce(struct Client *source_p, int action,
	   const char *reason, const char *context)
{
	const char *display = reason ? reason : "Spam filter";

	sendto_realops_snomask(SNO_GENERAL, L_ALL,
		"Spam filter: %s!%s@%s [target: %s] action=%s -- %s",
		source_p->name, source_p->username, source_p->host,
		context, sf_action_name(action), display);

	switch(action) {
	case SF_ACTION_WARN:
		/* Opers notified above; message is allowed through. */
		break;

	case SF_ACTION_BLOCK:
		/* Caller handles blocking by setting data->approved. */
		break;

	case SF_ACTION_KILL:
		ilog(L_KLINE, "SF KILL %s!%s@%s -- %s",
		     source_p->name, source_p->username,
		     source_p->host, display);
		exit_client(source_p, source_p, source_p, display);
		break;

	case SF_ACTION_KLINE: {
		ilog(L_KLINE, "SF KLINE %s!%s@%s -- %s",
		     source_p->name, source_p->username,
		     source_p->host, display);

		struct ConfItem *aconf = make_conf();
		aconf->status   = CONF_KILL;
		aconf->created  = op_current_time();
		aconf->hold     = op_current_time() + 3600;   /* 1-hour ban */
		aconf->lifetime = aconf->hold;
		aconf->user     = op_strdup(source_p->username);
		aconf->host     = op_strdup(source_p->orighost);
		aconf->passwd   = op_strdup(display);
		aconf->info.name = op_strdup("spamfilter");
		add_temp_kline(aconf);

		exit_client(source_p, source_p, source_p, display);
		break;
	}
	}
}

/* -------------------------------------------------------------------------
 * Message hooks
 * ---------------------------------------------------------------------- */

static void
h_sf_privmsg_channel(void *vdata)
{
	hook_data_privmsg_channel *data = vdata;

	/* Only filter locally-originated messages not already blocked. */
	if(data->approved != 0 || !MyClient(data->source_p))
		return;

	int target_flag = (data->msgtype == MESSAGE_TYPE_NOTICE)
			  ? SF_TARGET_NOTICE : SF_TARGET_CHANNEL;

	const char *reason = NULL;
	int action = sf_check(data->source_p, data->text, target_flag, &reason);
	if(action < 0)
		return;   /* clean message */

	if(action != SF_ACTION_WARN) {
		/*
		 * Send ERR_CANNOTSENDTOCHAN (404) to the sender BEFORE calling
		 * sf_enforce(), because enforce() may call exit_client() for kill/
		 * kline actions which frees source_p.  Setting data->approved tells
		 * the msg_channel handler to silently discard the message.
		 */
		sendto_one_numeric(data->source_p, ERR_CANNOTSENDTOCHAN,
				   form_str(ERR_CANNOTSENDTOCHAN),
				   data->chptr->chname);
		data->approved = ERR_CANNOTSENDTOCHAN;
	}
	sf_enforce(data->source_p, action, reason, data->chptr->chname);
}

static void
h_sf_privmsg_user(void *vdata)
{
	hook_data_privmsg_user *data = vdata;

	if(data->approved != 0 || !MyClient(data->source_p))
		return;

	int target_flag = (data->msgtype == MESSAGE_TYPE_NOTICE)
			  ? SF_TARGET_NOTICE : SF_TARGET_PRIVATE;

	const char *reason = NULL;
	int action = sf_check(data->source_p, data->text, target_flag, &reason);
	if(action < 0)
		return;

	if(action != SF_ACTION_WARN) {
		sendto_one_numeric(data->source_p, ERR_CANNOTSENDTOCHAN,
				   form_str(ERR_CANNOTSENDTOCHAN),
				   data->target_p->name);
		data->approved = ERR_CANNOTSENDTOCHAN;
	}
	sf_enforce(data->source_p, action, reason, data->target_p->name);
}

/*
 * Hook: fires at the start of every config read (including REHASH).
 * Clears all config-file rules so they are rebuilt from the new config.
 * Runtime rules are preserved across REHASHes.
 */
static void
h_sf_conf_read_start(void *unused)
{
	(void)unused;
	sf_clear_conf_rules();
}

/* -------------------------------------------------------------------------
 * SPAMFILTER operator command
 *
 * Syntax:
 *   SPAMFILTER LIST
 *   SPAMFILTER ADD <type> <target> <action> <match> [:<reason>]
 *   SPAMFILTER DEL <match>
 *   SPAMFILTER CLEAR
 *
 * All subcommands require IRC operator status.
 * Runtime rules survive REHASH but are lost on server restart.
 * Config-file rules cannot be modified via this command.
 * ---------------------------------------------------------------------- */

static void
mo_spamfilter(struct MsgBuf *msgbuf_p, struct Client *client_p,
	      struct Client *source_p, int parc, const char **parv)
{
	/* All subcommands are oper-only. */
	if(!IsOper(source_p)) {
		sendto_one(source_p, form_str(ERR_NOPRIVS),
			   me.name, source_p->name, "spamfilter");
		return;
	}

	const char *subcmd = parv[1];

	/* ------------------------------------------------------------------
	 * SPAMFILTER LIST
	 * ---------------------------------------------------------------- */
	if(irccmp(subcmd, "LIST") == 0) {
		int n = 0;
		op_dlink_node *ptr;
		OP_DLINK_FOREACH(ptr, sf_rules.head) {
			struct sf_rule *r = ptr->data;
			sendto_one_notice(source_p,
				":SPAMFILTER %d: [%s] type=%s target=%s action=%s "
				"score=%d match=%s reason=%s",
				++n,
				r->runtime ? "runtime" : "static",
				sf_type_name(r->type),
				sf_target_name(r->target),
				sf_action_name(r->action),
				r->score,
				r->match,
				r->reason ? r->reason : "(none)");
		}
		sendto_one_notice(source_p,
			":SPAMFILTER LIST: %d rule(s) active "
			"(threshold=%d, exempt_opers=%s, exempt_registered=%s)",
			n, sf_threshold,
			sf_exempt_opers      ? "yes" : "no",
			sf_exempt_registered ? "yes" : "no");
		return;
	}

	/* ------------------------------------------------------------------
	 * SPAMFILTER ADD <type> <target> <action> <match> [:<reason>]
	 * ---------------------------------------------------------------- */
	if(irccmp(subcmd, "ADD") == 0) {
		if(parc < 6) {
			sendto_one_notice(source_p,
				":Usage: SPAMFILTER ADD <type> <target> "
				"<action> <match> [:<reason>]");
			return;
		}

		const char *s_type   = parv[2];
		const char *s_target = parv[3];
		const char *s_action = parv[4];
		const char *s_match  = parv[5];
		const char *s_reason = (parc > 6) ? parv[6] : NULL;

		/* Parse type */
		int type;
		if(irccmp(s_type, "glob") == 0)
			type = SF_TYPE_GLOB;
		else if(irccmp(s_type, "regex") == 0)
			type = SF_TYPE_REGEX;
		else {
			sendto_one_notice(source_p,
				":SPAMFILTER ADD: unknown type '%s' "
				"(expected: glob, regex)", s_type);
			return;
		}

		/* Parse target */
		int target;
		if(irccmp(s_target, "channel") == 0)
			target = SF_TARGET_CHANNEL;
		else if(irccmp(s_target, "private") == 0)
			target = SF_TARGET_PRIVATE;
		else if(irccmp(s_target, "notice") == 0)
			target = SF_TARGET_NOTICE;
		else if(irccmp(s_target, "all") == 0)
			target = SF_TARGET_ALL;
		else {
			sendto_one_notice(source_p,
				":SPAMFILTER ADD: unknown target '%s' "
				"(expected: channel, private, notice, all)",
				s_target);
			return;
		}

		/* Parse action */
		int action;
		if(irccmp(s_action, "warn") == 0)
			action = SF_ACTION_WARN;
		else if(irccmp(s_action, "block") == 0)
			action = SF_ACTION_BLOCK;
		else if(irccmp(s_action, "kill") == 0)
			action = SF_ACTION_KILL;
		else if(irccmp(s_action, "kline") == 0)
			action = SF_ACTION_KLINE;
		else {
			sendto_one_notice(source_p,
				":SPAMFILTER ADD: unknown action '%s' "
				"(expected: warn, block, kill, kline)", s_action);
			return;
		}

		char errbuf[256] = "";
		struct sf_rule *r = sf_make_rule(s_match, type, target, action,
						 100 /* default score */,
						 s_reason, true /* runtime */,
						 errbuf, sizeof errbuf);
		if(!r) {
			sendto_one_notice(source_p,
				":SPAMFILTER ADD: bad regex \"%s\": %s",
				s_match, errbuf);
			return;
		}

		op_dlinkAddTail(r, &r->node, &sf_rules);

		sendto_one_notice(source_p,
			":SPAMFILTER ADD: added runtime rule — "
			"type=%s target=%s action=%s match=%s reason=%s",
			sf_type_name(type), sf_target_name(target),
			sf_action_name(action), r->match,
			r->reason ? r->reason : "(none)");

		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"Spam filter: %s!%s@%s added runtime rule "
			"type=%s target=%s action=%s match=%s",
			source_p->name, source_p->username, source_p->host,
			sf_type_name(type), sf_target_name(target),
			sf_action_name(action), r->match);

		ilog(L_MAIN, "SPAMFILTER ADD by %s!%s@%s: type=%s target=%s "
		     "action=%s match=%s reason=%s",
		     source_p->name, source_p->username, source_p->host,
		     sf_type_name(type), sf_target_name(target),
		     sf_action_name(action), r->match,
		     r->reason ? r->reason : "(none)");
		return;
	}

	/* ------------------------------------------------------------------
	 * SPAMFILTER DEL <match>
	 * ---------------------------------------------------------------- */
	if(irccmp(subcmd, "DEL") == 0) {
		if(parc < 3) {
			sendto_one_notice(source_p,
				":Usage: SPAMFILTER DEL <match>");
			return;
		}

		const char *s_match = parv[2];
		int removed = 0;

		op_dlink_node *ptr, *nptr;
		OP_DLINK_FOREACH_SAFE(ptr, nptr, sf_rules.head) {
			struct sf_rule *r = ptr->data;
			if(!r->runtime)
				continue;   /* static rules are read-only */
			if(strcmp(r->match, s_match) != 0)
				continue;
			op_dlinkDelete(ptr, &sf_rules);
			sf_free_rule(r);
			removed++;
		}

		if(removed > 0) {
			sendto_one_notice(source_p,
				":SPAMFILTER DEL: removed %d runtime rule(s) "
				"matching \"%s\"", removed, s_match);
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
				"Spam filter: %s!%s@%s removed %d runtime rule(s) "
				"matching \"%s\"",
				source_p->name, source_p->username, source_p->host,
				removed, s_match);
			ilog(L_MAIN, "SPAMFILTER DEL by %s!%s@%s: match=%s (%d removed)",
			     source_p->name, source_p->username, source_p->host,
			     s_match, removed);
		} else {
			sendto_one_notice(source_p,
				":SPAMFILTER DEL: no runtime rule found "
				"with match \"%s\"", s_match);
		}
		return;
	}

	/* ------------------------------------------------------------------
	 * SPAMFILTER CLEAR
	 * ---------------------------------------------------------------- */
	if(irccmp(subcmd, "CLEAR") == 0) {
		sf_clear_runtime_rules();
		sendto_one_notice(source_p,
			":SPAMFILTER CLEAR: all runtime rules removed");
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"Spam filter: %s!%s@%s cleared all runtime rules",
			source_p->name, source_p->username, source_p->host);
		ilog(L_MAIN, "SPAMFILTER CLEAR by %s!%s@%s",
		     source_p->name, source_p->username, source_p->host);
		return;
	}

	/* Unknown subcommand */
	sendto_one_notice(source_p,
		":SPAMFILTER: unknown subcommand \"%s\" "
		"(expected: LIST, ADD, DEL, CLEAR)", subcmd);
}

/* -------------------------------------------------------------------------
 * Hook registration
 * ---------------------------------------------------------------------- */

static mapi_hfn_list_av1 sf_hfnlist[] = {
	{ "privmsg_channel", h_sf_privmsg_channel, HOOK_NORMAL },
	{ "privmsg_user",    h_sf_privmsg_user,    HOOK_NORMAL },
	{ "conf_read_start", h_sf_conf_read_start, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

/* -------------------------------------------------------------------------
 * Command registration
 * ---------------------------------------------------------------------- */

struct Message spamfilter_msgtab = {
	"SPAMFILTER", 0, 0, 0, 0,
	{mg_unreg, mg_not_oper, mg_ignore, mg_ignore, mg_ignore, {mo_spamfilter, 2}}
};

mapi_clist_av1 sf_clist[] = { &spamfilter_msgtab, NULL };

/* -------------------------------------------------------------------------
 * Module lifecycle
 * ---------------------------------------------------------------------- */

static const char sf_desc[] =
	"Content-based spam filter: scored rules, glob/regex patterns, "
	"graduated actions (warn/block/kill/kline), REHASH-safe, "
	"runtime management via SPAMFILTER command";

static int
sf_modinit(void)
{
	memset(&sf_rules, 0, sizeof sf_rules);
	add_top_conf("spamfilter", sf_conf_begin, sf_conf_end,
		     sf_conf_table, NULL);
	return 0;
}

static void
sf_moddeinit(void)
{
	remove_top_conf("spamfilter");
	sf_clear_all_rules();
}

DECLARE_MODULE_AV2(spamfilter, sf_modinit, sf_moddeinit,
		   sf_clist, NULL, sf_hfnlist, NULL, NULL, sf_desc);
