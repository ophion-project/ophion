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
 *   REHASH-SAFE — all rules are torn down and rebuilt on each REHASH so
 *   the running config always reflects the file on disk.
 *
 * CONFIGURATION
 * -------------
 * Each spamfilter{} block defines one filter rule.  A block that omits
 * the 'match' directive is a settings-only block; it adjusts the global
 * threshold and exemption flags but adds no rule.  Multiple blocks may
 * appear in the config file; rules are evaluated in file order.
 *
 *   spamfilter {
 *       /* Global settings (apply across all rules; last value wins) */
 *       threshold          = 100;   /* score needed to fire (default: 100) */
 *       exempt_opers       = yes;   /* skip filter for opers  (default: yes) */
 *       exempt_registered  = no;    /* skip filter for authed (default: no)  */
 *   };
 *
 *   spamfilter {
 *       match  = "*http://*";       /* pattern (required to create a rule)   */
 *       type   = glob;              /* glob | regex              (default: glob)  */
 *       target = channel;           /* channel|private|notice|all(default: all)   */
 *       action = block;             /* warn|block|kill|kline     (default: block) */
 *       reason = "URL spam is not permitted.";
 *       score  = 100;               /* contribution to threshold (default: 100)   */
 *   };
 *
 * See doc/reference.conf for the full annotated example.
 */

#include "stdinc.h"
#include <regex.h>
#include "client.h"
#include "channel.h"
#include "hook.h"
#include "ircd.h"
#include "logger.h"
#include "match.h"
#include "modules.h"
#include "newconf.h"
#include "numeric.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "s_serv.h"
#include "send.h"

/* -------------------------------------------------------------------------
 * Constants
 * ---------------------------------------------------------------------- */

#define SF_TYPE_GLOB    0
#define SF_TYPE_REGEX   1

/* Target bitmasks — combined into SF_TARGET_ALL for "all" */
#define SF_TARGET_CHANNEL  0x01
#define SF_TARGET_PRIVATE  0x02
#define SF_TARGET_NOTICE   0x04
#define SF_TARGET_ALL      (SF_TARGET_CHANNEL | SF_TARGET_PRIVATE | SF_TARGET_NOTICE)

/* Actions ordered by severity (higher = more severe) */
#define SF_ACTION_WARN   0
#define SF_ACTION_BLOCK  1
#define SF_ACTION_KILL   2
#define SF_ACTION_KLINE  3

/* -------------------------------------------------------------------------
 * Rule structure
 * ---------------------------------------------------------------------- */

struct sf_rule {
	char    *match;          /* raw pattern string (for logging) */
	int      type;           /* SF_TYPE_GLOB or SF_TYPE_REGEX */
	regex_t  regex;          /* compiled regex (valid when type == REGEX) */
	int      regex_compiled; /* non-zero if regex has been compiled */
	int      target;         /* SF_TARGET_* bitmask */
	int      action;         /* SF_ACTION_* */
	char    *reason;         /* human-readable reason shown to sender/opers */
	int      score;          /* contribution to per-message score accumulator */
	op_dlink_node node;
};

/* -------------------------------------------------------------------------
 * Module-level state
 * ---------------------------------------------------------------------- */

static op_dlink_list sf_rules;

/* Global settings — reset each time the config is (re)loaded */
static int  sf_threshold         = 100;
static bool sf_exempt_opers      = true;
static bool sf_exempt_registered = false;

/* Per-block parser accumulator — reset in sf_conf_begin() */
static char *yy_sf_match    = NULL;
static char *yy_sf_reason   = NULL;
static int   yy_sf_type     = SF_TYPE_GLOB;
static int   yy_sf_target   = SF_TARGET_ALL;
static int   yy_sf_action   = SF_ACTION_BLOCK;
static int   yy_sf_score    = 100;
static bool  yy_sf_has_rule = false;   /* true once 'match' is seen */

/* -------------------------------------------------------------------------
 * Helpers
 * ---------------------------------------------------------------------- */

static void
sf_free_rule(struct sf_rule *r)
{
	if(r->regex_compiled)
		regfree(&r->regex);
	op_free(r->match);
	op_free(r->reason);
	op_free(r);
}

/* Clear all rules and reset global settings to defaults. */
static void
sf_clear_rules(void)
{
	op_dlink_node *ptr, *nptr;
	OP_DLINK_FOREACH_SAFE(ptr, nptr, sf_rules.head) {
		sf_free_rule(ptr->data);
		op_dlinkDestroy(ptr, &sf_rules);
	}
	sf_threshold         = 100;
	sf_exempt_opers      = true;
	sf_exempt_registered = false;
}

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

/* -------------------------------------------------------------------------
 * Config: begin / end callbacks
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
	/* Blocks without 'match' only adjust global settings. */
	if(!yy_sf_has_rule)
		return 0;

	struct sf_rule *r = op_malloc(sizeof *r);
	memset(r, 0, sizeof *r);

	r->match  = yy_sf_match;  yy_sf_match  = NULL;
	r->reason = yy_sf_reason; yy_sf_reason = NULL;
	r->type   = yy_sf_type;
	r->target = yy_sf_target;
	r->action = yy_sf_action;
	r->score  = yy_sf_score;

	if(r->type == SF_TYPE_REGEX) {
		char errbuf[256];
		int err = regcomp(&r->regex, r->match,
				  REG_EXTENDED | REG_ICASE | REG_NOSUB);
		if(err) {
			regerror(err, &r->regex, errbuf, sizeof errbuf);
			conf_report_error("spamfilter: bad regex \"%s\": %s",
					  r->match, errbuf);
			sf_free_rule(r);
			return -1;
		}
		r->regex_compiled = 1;
	}

	op_dlinkAddTail(r, &r->node, &sf_rules);
	return 0;
}

/* -------------------------------------------------------------------------
 * Config: directive handlers
 * ---------------------------------------------------------------------- */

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

/* -------------------------------------------------------------------------
 * Config: descriptor table
 * ---------------------------------------------------------------------- */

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
 * Returns the highest-priority action whose rules' combined score meets or
 * exceeds sf_threshold, or -1 if the message is clean.
 * ---------------------------------------------------------------------- */

static int
sf_check(struct Client *source_p, const char *text, int target_flag,
	 const char **reason_out)
{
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
 * The 'block' case is handled by the hook (setting data->approved), so
 * this function only needs to handle warn, kill, and kline.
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
		/* Caller blocks by setting data->approved; nothing else needed. */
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

		/* Disconnect the matching client immediately. */
		exit_client(source_p, source_p, source_p, display);
		break;
	}
	}
}

/* -------------------------------------------------------------------------
 * Hooks
 * ---------------------------------------------------------------------- */

static void
h_sf_privmsg_channel(void *vdata)
{
	hook_data_privmsg_channel *data = vdata;

	/* Only filter messages from locally-connected clients that haven't
	 * already been blocked by another hook. */
	if(data->approved != 0 || !MyClient(data->source_p))
		return;

	int target_flag = (data->msgtype == MESSAGE_TYPE_NOTICE)
			  ? SF_TARGET_NOTICE : SF_TARGET_CHANNEL;

	const char *reason = NULL;
	int action = sf_check(data->source_p, data->text, target_flag, &reason);
	if(action < 0)
		return;

	sf_enforce(data->source_p, action, reason, data->chptr->chname);

	if(action != SF_ACTION_WARN)
		data->approved = ERR_CANNOTSENDTOCHAN;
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

	sf_enforce(data->source_p, action, reason, data->target_p->name);

	if(action != SF_ACTION_WARN)
		data->approved = ERR_CANNOTSENDTOCHAN;
}

/* Clear rules at the start of each config read so REHASH rebuilds fresh. */
static void
h_sf_conf_read_start(void *unused)
{
	(void)unused;
	sf_clear_rules();
}

/* -------------------------------------------------------------------------
 * Hook list
 * ---------------------------------------------------------------------- */

static mapi_hfn_list_av1 sf_hfnlist[] = {
	{ "privmsg_channel", h_sf_privmsg_channel, HOOK_NORMAL },
	{ "privmsg_user",    h_sf_privmsg_user,    HOOK_NORMAL },
	{ "conf_read_start", h_sf_conf_read_start, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

/* -------------------------------------------------------------------------
 * Module lifecycle
 * ---------------------------------------------------------------------- */

static const char sf_desc[] =
	"Content-based spam filter: scored rules, glob/regex patterns, "
	"graduated actions (warn/block/kill/kline), REHASH-safe";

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
	sf_clear_rules();
}

DECLARE_MODULE_AV2(spamfilter, sf_modinit, sf_moddeinit,
		   NULL, NULL, sf_hfnlist, NULL, NULL, sf_desc);
