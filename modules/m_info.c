/*
 * Ophion IRC Server
 * modules/m_info.c — INFO command
 *
 * Sends the server's technical information and (for IRC operators) the full
 * runtime configuration table, matching what is actually running rather
 * than build-time defaults.
 *
 * Copyright (C) 1990 Jarkko Oikarinen and University of Oulu
 * Copyright (C) 1996-2001 Hybrid Development Team
 * Copyright (C) 2002-2009 ircd-ratbox Development Team
 * Copyright (C) 2005-2016 charybdis development team
 * Copyright (C) 2024-2026 Ophion Development Team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */

#include "stdinc.h"
#include "channel.h"
#include "client.h"
#include "match.h"
#include "ircd.h"
#include "hook.h"
#include "numeric.h"
#include "s_serv.h"
#include "s_user.h"
#include "send.h"
#include "s_conf.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "s_newconf.h"

static const char info_desc[] =
	"Provides the INFO command: server technical info, uptime, and runtime configuration";

/* Forward declarations */
static void m_info(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void mo_info(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void send_info_text(struct Client *);
static void send_server_info(struct Client *);
static void send_build_info(struct Client *);
static void send_conf_options(struct Client *);
static void info_spy(struct Client *);

struct Message info_msgtab = {
	"INFO", 0, 0, 0, 0,
	{mg_unreg, {m_info, 0}, {mo_info, 0}, mg_ignore, mg_ignore, {mo_info, 0}}
};

int doing_info_hook;

mapi_clist_av1 info_clist[] = { &info_msgtab, NULL };
mapi_hlist_av1 info_hlist[] = {
	{ "doing_info", &doing_info_hook },
	{ NULL, NULL }
};

DECLARE_MODULE_AV2(info, NULL, NULL, info_clist, info_hlist, NULL, NULL, NULL, info_desc);


/* ---------------------------------------------------------------------------
 * Runtime configuration table
 *
 * Shown only to IRC operators via mo_info().  Each entry points directly into
 * the live config structs so the values always reflect the running state.
 *
 * output_type selects how the void *option pointer is interpreted and
 * formatted:
 *
 *   INFO_STRING     — char **: dereference and print as string ("NONE" if NULL)
 *   INFO_DECIMAL    — int *: print as decimal
 *   INFO_BOOLEAN    — int *: print as ON / OFF
 *   INFO_BOOLEAN_YN — int *: print as YES / NO
 *   INFO_BOOLEAN2   — int *: 0=NO, 1=MASK, 2=YES
 *   INFO_SECTION    — name is a section header; option and desc are ignored
 * --------------------------------------------------------------------------- */

#define INFO_STRING     0x01
#define INFO_DECIMAL    0x04
#define INFO_BOOLEAN    0x08
#define INFO_BOOLEAN_YN 0x10
#define INFO_BOOLEAN2   0x20
#define INFO_SECTION    0x40

struct info_entry {
	const char   *name;
	unsigned int  output_type;
	void         *option;
	const char   *desc;
};

static struct info_entry info_table[] = {

	/* ---- General -------------------------------------------------------- */
	{ "General", INFO_SECTION, NULL, NULL },
	{ "network_name",            INFO_STRING,
	  &ServerInfo.network_name,
	  "Network name" },
	{ "max_connections",         INFO_DECIMAL,
	  &maxconnections,
	  "Hard limit on simultaneous connections" },
	{ "opers_see_all_users",     INFO_BOOLEAN_YN,
	  &opers_see_all_users,
	  "Farconnect notices available or operspy accountability limited" },

	/* ---- Client behaviour ----------------------------------------------- */
	{ "Client Behaviour", INFO_SECTION, NULL, NULL },
	{ "post_registration_delay", INFO_DECIMAL,
	  &ConfigFileEntry.post_registration_delay,
	  "Seconds before commands are processed from a newly registered client" },
	{ "anti_nick_flood",         INFO_BOOLEAN,
	  &ConfigFileEntry.anti_nick_flood,
	  "Enforce NICK change flood limits" },
	{ "max_nick_changes",        INFO_DECIMAL,
	  &ConfigFileEntry.max_nick_changes,
	  "NICK changes allowed before anti-flood triggers" },
	{ "max_nick_time",           INFO_DECIMAL,
	  &ConfigFileEntry.max_nick_time,
	  "Time window (seconds) for max_nick_changes" },
	{ "nick_delay",              INFO_DECIMAL,
	  &ConfigFileEntry.nick_delay,
	  "Seconds nicks remain locked after a netsplit" },
	{ "anti_spam_exit_message_time", INFO_DECIMAL,
	  &ConfigFileEntry.anti_spam_exit_message_time,
	  "Minimum connection time (seconds) to allow a QUIT message" },
	{ "caller_id_wait",          INFO_DECIMAL,
	  &ConfigFileEntry.caller_id_wait,
	  "Minimum delay (seconds) between UMODE +g notifications" },
	{ "client_exit",             INFO_BOOLEAN,
	  &ConfigFileEntry.client_exit,
	  "Prepend 'Quit:' to user-supplied QUIT messages" },
	{ "disable_auth",            INFO_BOOLEAN_YN,
	  &ConfigFileEntry.disable_auth,
	  "Bypass authd: skip ident, rDNS, and DNSBL for all connections" },
	{ "disable_fake_channels",   INFO_BOOLEAN_YN,
	  &ConfigFileEntry.disable_fake_channels,
	  "Reject channel names containing formatting characters" },
	{ "dots_in_ident",           INFO_DECIMAL,
	  &ConfigFileEntry.dots_in_ident,
	  "Dots permitted in an ident string" },
	{ "max_accept",              INFO_DECIMAL,
	  &ConfigFileEntry.max_accept,
	  "Maximum entries on a user's ACCEPT list" },
	{ "max_targets",             INFO_DECIMAL,
	  &ConfigFileEntry.max_targets,
	  "Maximum PRIVMSG/NOTICE targets per command" },
	{ "short_motd",              INFO_BOOLEAN_YN,
	  &ConfigFileEntry.short_motd,
	  "Show a 'please read MOTD' notice rather than the full MOTD" },
	{ "away_interval",           INFO_DECIMAL,
	  &ConfigFileEntry.away_interval,
	  "Minimum seconds between AWAY changes" },
	{ "ping_cookie",             INFO_BOOLEAN,
	  &ConfigFileEntry.ping_cookie,
	  "Require a PING cookie handshake during registration" },
	{ "connect_timeout",         INFO_DECIMAL,
	  &ConfigFileEntry.connect_timeout,
	  "Timeout (seconds) for outbound server connections" },

	/* ---- Default strings ------------------------------------------------ */
	{ "Default Strings", INFO_SECTION, NULL, NULL },
	{ "default_adminstring",     INFO_STRING,
	  &ConfigFileEntry.default_adminstring,
	  "Default /whois adminstring" },
	{ "default_operstring",      INFO_STRING,
	  &ConfigFileEntry.default_operstring,
	  "Default /whois operstring" },
	{ "servicestring",           INFO_STRING,
	  &ConfigFileEntry.servicestring,
	  "/whois string shown for opered services" },

	/* ---- Flood / rate limiting ------------------------------------------ */
	{ "Flood / Rate Limiting", INFO_SECTION, NULL, NULL },
	{ "default_floodcount",      INFO_DECIMAL,
	  &ConfigFileEntry.default_floodcount,
	  "Startup value of per-client flood counter" },
	{ "client_flood_max_lines",  INFO_DECIMAL,
	  &ConfigFileEntry.client_flood_max_lines,
	  "Lines received before a client is excess-flooded" },
	{ "client_flood_burst_rate", INFO_DECIMAL,
	  &ConfigFileEntry.client_flood_burst_rate,
	  "Maximum lines per second during the flood burst grace period" },
	{ "client_flood_burst_max",  INFO_DECIMAL,
	  &ConfigFileEntry.client_flood_burst_max,
	  "Lines to process at once before delaying further input" },
	{ "client_flood_message_num",INFO_DECIMAL,
	  &ConfigFileEntry.client_flood_message_num,
	  "Messages allowed per client_flood_message_time (outside burst)" },
	{ "client_flood_message_time",INFO_DECIMAL,
	  &ConfigFileEntry.client_flood_message_time,
	  "Time window (seconds) for client_flood_message_num" },
	{ "pace_wait",               INFO_DECIMAL,
	  &ConfigFileEntry.pace_wait,
	  "Minimum delay (seconds) between expensive commands (e.g. INFO)" },
	{ "pace_wait_simple",        INFO_DECIMAL,
	  &ConfigFileEntry.pace_wait_simple,
	  "Minimum delay (seconds) between lighter rate-limited commands" },
	{ "max_ratelimit_tokens",    INFO_DECIMAL,
	  &ConfigFileEntry.max_ratelimit_tokens,
	  "Maximum tokens that can accumulate for rate-limited commands" },
	{ "reject_after_count",      INFO_DECIMAL,
	  &ConfigFileEntry.reject_after_count,
	  "Failed-connection threshold before a host is reject-cached" },
	{ "reject_ban_time",         INFO_DECIMAL,
	  &ConfigFileEntry.reject_ban_time,
	  "Duration (seconds) of reject-cache entries" },
	{ "reject_duration",         INFO_DECIMAL,
	  &ConfigFileEntry.reject_duration,
	  "How long (seconds) a reject-cached host remains blocked" },
	{ "throttle_count",          INFO_DECIMAL,
	  &ConfigFileEntry.throttle_count,
	  "Connection count threshold for throttling" },
	{ "throttle_duration",       INFO_DECIMAL,
	  &ConfigFileEntry.throttle_duration,
	  "Duration (seconds) of connection throttle" },
	{ "no_oper_flood",           INFO_BOOLEAN,
	  &ConfigFileEntry.no_oper_flood,
	  "Exempt IRC operators from client flood limits" },

	/* ---- Operator settings ---------------------------------------------- */
	{ "Operators", INFO_SECTION, NULL, NULL },
	{ "failed_oper_notice",      INFO_BOOLEAN,
	  &ConfigFileEntry.failed_oper_notice,
	  "Notify opers when /OPER is attempted with a wrong password" },
	{ "operspy_admin_only",      INFO_BOOLEAN,
	  &ConfigFileEntry.operspy_admin_only,
	  "Restrict +Z operspy notices to IRC admins only" },
	{ "operspy_dont_care_user_info", INFO_BOOLEAN,
	  &ConfigFileEntry.operspy_dont_care_user_info,
	  "Relax operspy accountability for non-channel targets" },
	{ "tls_ciphers_oper_only",   INFO_BOOLEAN_YN,
	  &ConfigFileEntry.tls_ciphers_oper_only,
	  "Hide TLS cipher info in /whois for non-opers" },

	/* ---- Bans ----------------------------------------------------------- */
	{ "Bans", INFO_SECTION, NULL, NULL },
	{ "kline_reason",            INFO_STRING,
	  &ConfigFileEntry.kline_reason,
	  "Reason text shown to K-lined clients on disconnect" },
	{ "kline_with_reason",       INFO_BOOLEAN_YN,
	  &ConfigFileEntry.kline_with_reason,
	  "Show K-line reason to the client being disconnected" },
	{ "dline_with_reason",       INFO_BOOLEAN_YN,
	  &ConfigFileEntry.dline_with_reason,
	  "Show D-line reason to the client being disconnected" },
	{ "min_nonwildcard",         INFO_DECIMAL,
	  &ConfigFileEntry.min_nonwildcard,
	  "Minimum non-wildcard characters required in a K-line mask" },
	{ "min_nonwildcard_simple",  INFO_DECIMAL,
	  &ConfigFileEntry.min_nonwildcard_simple,
	  "Minimum non-wildcard characters required in X-line/RESV masks" },
	{ "non_redundant_klines",    INFO_BOOLEAN,
	  &ConfigFileEntry.non_redundant_klines,
	  "Reject K-lines already covered by an existing ban" },
	{ "use_propagated_bans",     INFO_BOOLEAN,
	  &ConfigFileEntry.use_propagated_bans,
	  "KLINE creates network-propagated bans" },
	{ "tkline_expire_notices",   INFO_BOOLEAN,
	  &ConfigFileEntry.tkline_expire_notices,
	  "Send oper notices when temporary K-lines expire" },

	/* ---- Logging -------------------------------------------------------- */
	{ "Logging", INFO_SECTION, NULL, NULL },
	{ "fname_userlog",           INFO_STRING,
	  &ConfigFileEntry.fname_userlog,
	  "User connection log file" },
	{ "fname_fuserlog",          INFO_STRING,
	  &ConfigFileEntry.fname_fuserlog,
	  "Failed user connection log file" },
	{ "fname_operlog",           INFO_STRING,
	  &ConfigFileEntry.fname_operlog,
	  "Successful /OPER log file" },
	{ "fname_foperlog",          INFO_STRING,
	  &ConfigFileEntry.fname_foperlog,
	  "Failed /OPER attempt log file" },
	{ "fname_serverlog",         INFO_STRING,
	  &ConfigFileEntry.fname_serverlog,
	  "Server link/delink log file" },
	{ "fname_killlog",           INFO_STRING,
	  &ConfigFileEntry.fname_killlog,
	  "KILL log file" },
	{ "fname_klinelog",          INFO_STRING,
	  &ConfigFileEntry.fname_klinelog,
	  "K-line and D-line log file" },
	{ "fname_operspylog",        INFO_STRING,
	  &ConfigFileEntry.fname_operspylog,
	  "Operspy log file" },
	{ "fname_ioerrorlog",        INFO_STRING,
	  &ConfigFileEntry.fname_ioerrorlog,
	  "I/O error log file" },

	/* ---- Server notices ------------------------------------------------- */
	{ "Server Notices", INFO_SECTION, NULL, NULL },
	{ "global_snotices",         INFO_BOOLEAN_YN,
	  &ConfigFileEntry.global_snotices,
	  "Propagate certain server notices network-wide" },
	{ "hide_error_messages",     INFO_BOOLEAN2,
	  &ConfigFileEntry.hide_error_messages,
	  "Hide ERROR messages from other servers (NO/MASK/YES)" },
	{ "hide_spoof_ips",          INFO_BOOLEAN_YN,
	  &ConfigFileEntry.hide_spoof_ips,
	  "Hide real IPs of spoofed users from opers" },

	/* ---- Server hiding -------------------------------------------------- */
	{ "Server Hiding", INFO_SECTION, NULL, NULL },
	{ "flatten_links",           INFO_BOOLEAN_YN,
	  &ConfigServerHide.flatten_links,
	  "Flatten /LINKS output to hide network topology" },
	{ "disable_hidden",          INFO_BOOLEAN_YN,
	  &ConfigServerHide.disable_hidden,
	  "Prevent servers from hiding themselves in a flattened /LINKS" },
	{ "hidden",                  INFO_BOOLEAN_YN,
	  &ConfigServerHide.hidden,
	  "Hide this server from flattened /LINKS on remote servers" },
	{ "links_delay",             INFO_DECIMAL,
	  &ConfigServerHide.links_delay,
	  "Interval (seconds) between /LINKS cache rebuilds" },

	/* ---- Channels ------------------------------------------------------- */
	{ "Channels", INFO_SECTION, NULL, NULL },
	{ "knock_delay",             INFO_DECIMAL,
	  &ConfigChannel.knock_delay,
	  "Minimum delay (seconds) between a user's /KNOCK attempts" },
	{ "knock_delay_channel",     INFO_DECIMAL,
	  &ConfigChannel.knock_delay_channel,
	  "Minimum delay (seconds) between /KNOCK attempts to the same channel" },
	{ "disable_local_channels",  INFO_BOOLEAN_YN,
	  &ConfigChannel.disable_local_channels,
	  "Disable local (&) channels" },
	{ "max_bans",                INFO_DECIMAL,
	  &ConfigChannel.max_bans,
	  "Maximum +b/+e/+I/+q entries per channel" },
	{ "max_bans_large",          INFO_DECIMAL,
	  &ConfigChannel.max_bans_large,
	  "Maximum +b/+e/+I/+q entries per +L (large ban list) channel" },
	{ "max_chans_per_user",      INFO_DECIMAL,
	  &ConfigChannel.max_chans_per_user,
	  "Maximum channels a user may join" },
	{ "max_chans_per_user_large",INFO_DECIMAL,
	  &ConfigChannel.max_chans_per_user_large,
	  "Maximum channels for users with extended channel privileges" },
	{ "only_ascii_channels",     INFO_BOOLEAN_YN,
	  &ConfigChannel.only_ascii_channels,
	  "Restrict channel names to ASCII characters" },
	{ "use_except",              INFO_BOOLEAN_YN,
	  &ConfigChannel.use_except,
	  "Enable ban exception mode (+e)" },
	{ "use_invex",               INFO_BOOLEAN_YN,
	  &ConfigChannel.use_invex,
	  "Enable invite exception mode (+I)" },
	{ "use_forward",             INFO_BOOLEAN_YN,
	  &ConfigChannel.use_forward,
	  "Enable channel forwarding" },
	{ "use_knock",               INFO_BOOLEAN_YN,
	  &ConfigChannel.use_knock,
	  "Enable /KNOCK" },
	{ "resv_forcepart",          INFO_BOOLEAN_YN,
	  &ConfigChannel.resv_forcepart,
	  "Force-part local users when their channel is RESV'd" },
	{ "opmod_send_statusmsg",    INFO_BOOLEAN_YN,
	  &ConfigChannel.opmod_send_statusmsg,
	  "Deliver messages to @#channel when a message is blocked by +z" },

	/* ---- TS / server linking -------------------------------------------- */
	{ "TS / Server Linking", INFO_SECTION, NULL, NULL },
	{ "ts_max_delta",            INFO_DECIMAL,
	  &ConfigFileEntry.ts_max_delta,
	  "Maximum permitted TS delta from another server (seconds)" },
	{ "ts_warn_delta",           INFO_DECIMAL,
	  &ConfigFileEntry.ts_warn_delta,
	  "TS delta (seconds) that triggers a warning without disconnecting" },
	{ "warn_no_nline",           INFO_BOOLEAN,
	  &ConfigFileEntry.warn_no_nline,
	  "Warn when a connecting server has no connect{} block" },

	/* ---- STATS visibility ----------------------------------------------- */
	{ "STATS Visibility", INFO_SECTION, NULL, NULL },
	{ "stats_e_disabled",        INFO_BOOLEAN_YN,
	  &ConfigFileEntry.stats_e_disabled,
	  "Disable STATS e output" },
	{ "stats_c_oper_only",       INFO_BOOLEAN_YN,
	  &ConfigFileEntry.stats_c_oper_only,
	  "Restrict STATS C to operators" },
	{ "stats_h_oper_only",       INFO_BOOLEAN_YN,
	  &ConfigFileEntry.stats_h_oper_only,
	  "Restrict STATS H to operators" },
	{ "stats_i_oper_only",       INFO_BOOLEAN2,
	  &ConfigFileEntry.stats_i_oper_only,
	  "Restrict STATS I to operators (NO/MASK/YES)" },
	{ "stats_k_oper_only",       INFO_BOOLEAN2,
	  &ConfigFileEntry.stats_k_oper_only,
	  "Restrict STATS K to operators (NO/MASK/YES)" },
	{ "stats_o_oper_only",       INFO_BOOLEAN_YN,
	  &ConfigFileEntry.stats_o_oper_only,
	  "Restrict STATS O to operators" },
	{ "stats_P_oper_only",       INFO_BOOLEAN_YN,
	  &ConfigFileEntry.stats_P_oper_only,
	  "Restrict STATS P to operators" },
	{ "stats_y_oper_only",       INFO_BOOLEAN_YN,
	  &ConfigFileEntry.stats_y_oper_only,
	  "Restrict STATS Y to operators" },

	/* sentinel */
	{ NULL, 0, NULL, NULL }
};


/* ---------------------------------------------------------------------------
 * Low-level send helpers
 * --------------------------------------------------------------------------- */

/* Send a plain text INFO line. */
static void
iln(struct Client *source_p, const char *text)
{
	sendto_one_numeric(source_p, RPL_INFO, form_str(RPL_INFO), text);
}

/* Send a formatted INFO line. */
static void __attribute__((format(printf, 2, 3)))
ilf(struct Client *source_p, const char *fmt, ...)
{
	char buf[400];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	sendto_one_numeric(source_p, RPL_INFO, form_str(RPL_INFO), buf);
}


/* ---------------------------------------------------------------------------
 * send_info_text
 *
 * Emits the static credit and copyright lines from infotext[] (generated
 * by ircd/version.c.SH from the CREDITS file at build time).
 * --------------------------------------------------------------------------- */
static void
send_info_text(struct Client *source_p)
{
	for (const char **line = infotext; *line; line++)
		sendto_one_numeric(source_p, RPL_INFO, form_str(RPL_INFO), *line);

	sendto_one_numeric(source_p, RPL_INFO, form_str(RPL_INFO), "");
}


/* ---------------------------------------------------------------------------
 * format_uptime — write "N days, N hours, N minutes, N seconds" into buf
 * --------------------------------------------------------------------------- */
static void
format_uptime(char *buf, size_t len)
{
	time_t uptime   = op_current_time() - startup_time;
	long   days     = uptime / 86400;
	long   hours    = (uptime % 86400) / 3600;
	long   minutes  = (uptime % 3600) / 60;
	long   seconds  = uptime % 60;

	if(days > 0)
		snprintf(buf, len, "%ld day%s, %ld hour%s, %ld minute%s, %ld second%s",
			days,    days    == 1 ? "" : "s",
			hours,   hours   == 1 ? "" : "s",
			minutes, minutes == 1 ? "" : "s",
			seconds, seconds == 1 ? "" : "s");
	else if(hours > 0)
		snprintf(buf, len, "%ld hour%s, %ld minute%s, %ld second%s",
			hours,   hours   == 1 ? "" : "s",
			minutes, minutes == 1 ? "" : "s",
			seconds, seconds == 1 ? "" : "s");
	else if(minutes > 0)
		snprintf(buf, len, "%ld minute%s, %ld second%s",
			minutes, minutes == 1 ? "" : "s",
			seconds, seconds == 1 ? "" : "s");
	else if(seconds > 0)
		snprintf(buf, len, "%ld second%s",
			seconds, seconds == 1 ? "" : "s");
	else
		snprintf(buf, len, "just started");
}


/* ---------------------------------------------------------------------------
 * send_server_info
 *
 * Technical server snapshot — version, uptime, current user/channel/server
 * counts, peak stats, and library version.  Sent to everyone.
 * --------------------------------------------------------------------------- */
static void
send_server_info(struct Client *source_p)
{
	char uptime[80];
	unsigned long lclients = op_dlink_list_length(&lclient_list);
	unsigned long lservs   = op_dlink_list_length(&serv_list);
	unsigned long gservs   = op_dlink_list_length(&global_serv_list);
	unsigned long chans    = op_dlink_list_length(&global_channel_list);
	unsigned long opers    = op_dlink_list_length(&oper_list);

	format_uptime(uptime, sizeof(uptime));

	iln(source_p, "");
	ilf(source_p, "  %-17s: %s",         "Version", ircd_version);
	ilf(source_p, "  %-17s: %s (%s)",    "Server",  me.name, me.info);
	ilf(source_p, "  %-17s: %s",         "Network",
		ServerInfo.network_name ? ServerInfo.network_name : "(unset)");
	ilf(source_p, "  %-17s: %s  (compile #%s)", "Built", creation, generation);
	ilf(source_p, "  %-17s: %s",         "Uptime",  uptime);

	iln(source_p, "");
	ilf(source_p, "  %-17s: %lu current, %d peak",
		"Local users",  lclients, Count.max_loc);
	ilf(source_p, "  %-17s: %d current, %d peak",
		"Global users", Count.total, Count.max_tot);
	ilf(source_p, "  %-17s: %d invisible, %lu oper%s",
		"Presence",     Count.invisi, opers, opers == 1 ? "" : "s");
	ilf(source_p, "  %-17s: %lu", "Channels", chans);
	ilf(source_p, "  %-17s: %lu local, %lu known",
		"Servers",      lservs, gservs);
	ilf(source_p, "  %-17s: %d peak", "Peak conns", MaxConnectionCount);

	iln(source_p, "");
	ilf(source_p, "  %-17s: %s", "Library", op_lib_version());
	iln(source_p, "");
}


/* ---------------------------------------------------------------------------
 * send_build_info
 *
 * Build-time paths, compile-time limits, feature flags, and event loop
 * performance.  Sent only to IRC operators.
 * --------------------------------------------------------------------------- */
static void
send_build_info(struct Client *source_p)
{
	unsigned long avg_lag = loop_lag_count > 0
		? (unsigned long)(loop_lag_total_ms / loop_lag_count) : 0;

	iln(source_p, "  [Build-time Paths & Limits]");
	iln(source_p, "");
	ilf(source_p, "  %-17s: %s", "Config file",   CPATH);
	ilf(source_p, "  %-17s: %s", "Config dir",    DPATH);
	ilf(source_p, "  %-17s: %s", "MOTD",          MPATH);
	ilf(source_p, "  %-17s: %s", "Oper MOTD",     OPATH);
	ilf(source_p, "  %-17s: %s", "Server binary", SPATH);
	ilf(source_p, "  %-17s: %s", "PID file",      PPATH);
	ilf(source_p, "  %-17s: %s", "Log file",      LPATH);
	ilf(source_p, "  %-17s: %s", "Help (opers)",  HPATH);
	ilf(source_p, "  %-17s: %s", "Help (users)",  UHPATH);
	iln(source_p, "");
	ilf(source_p, "  %-17s: %d", "SOMAXCONN",     SOMAXCONN);
	ilf(source_p, "  %-17s: %d", "Nick history",  NICKNAMEHISTORYLENGTH);
#ifdef HAVE_WOLFSSL
	ilf(source_p, "  %-17s: wolfSSL (compiled in)", "TLS");
#else
	ilf(source_p, "  %-17s: not available", "TLS");
#endif
#ifdef HAVE_LIBZ
	ilf(source_p, "  %-17s: yes (compiled in)", "zlib");
#else
	ilf(source_p, "  %-17s: no", "zlib");
#endif

	iln(source_p, "");
	iln(source_p, "  [Event Loop]");
	iln(source_p, "");
	ilf(source_p, "  %-17s: max %lu ms, avg %lu ms",
		"Loop lag", loop_lag_max_ms, avg_lag);
	iln(source_p, "");
}


/* ---------------------------------------------------------------------------
 * send_conf_options
 *
 * Walks info_table[] and sends each entry.  Section entries produce a blank
 * line and a bracketed header.  Called only for opers (IsOperGeneral check
 * in mo_info).
 * --------------------------------------------------------------------------- */
static void
send_conf_options(struct Client *source_p)
{
	iln(source_p, "  [Runtime Configuration]");
	iln(source_p, "");
	ilf(source_p, "  %-30s %-16s %s", "Name", "Value", "Description");
	ilf(source_p, "  %-30s %-16s %s", "----", "-----", "-----------");

	for (int i = 0; info_table[i].name; i++) {
		const struct info_entry *e = &info_table[i];

		switch (e->output_type) {
		case INFO_SECTION:
			iln(source_p, "");
			ilf(source_p, "  [%s]", e->name);
			break;
		case INFO_STRING: {
			const char *v = *(const char **)e->option;
			sendto_one(source_p, ":%s %d %s :  %-30s %-16s [%s]",
				get_id(&me, source_p), RPL_INFO,
				get_id(source_p, source_p),
				e->name, v ? v : "NONE", e->desc);
			break;
		}
		case INFO_DECIMAL:
			sendto_one(source_p, ":%s %d %s :  %-30s %-16d [%s]",
				get_id(&me, source_p), RPL_INFO,
				get_id(source_p, source_p),
				e->name, *(int *)e->option, e->desc);
			break;
		case INFO_BOOLEAN:
			sendto_one(source_p, ":%s %d %s :  %-30s %-16s [%s]",
				get_id(&me, source_p), RPL_INFO,
				get_id(source_p, source_p),
				e->name,
				*(int *)e->option ? "ON" : "OFF",
				e->desc);
			break;
		case INFO_BOOLEAN_YN:
			sendto_one(source_p, ":%s %d %s :  %-30s %-16s [%s]",
				get_id(&me, source_p), RPL_INFO,
				get_id(source_p, source_p),
				e->name,
				*(int *)e->option ? "YES" : "NO",
				e->desc);
			break;
		case INFO_BOOLEAN2: {
			int v = *(int *)e->option;
			sendto_one(source_p, ":%s %d %s :  %-30s %-16s [%s]",
				get_id(&me, source_p), RPL_INFO,
				get_id(source_p, source_p),
				e->name,
				v == 0 ? "NO" : v == 1 ? "MASK" : "YES",
				e->desc);
			break;
		}
		}
	}

	iln(source_p, "");
}


/* ---------------------------------------------------------------------------
 * info_spy
 *
 * Fires the "doing_info" hook so other modules (e.g. operspy logging) can
 * observe and log INFO requests.
 * --------------------------------------------------------------------------- */
static void
info_spy(struct Client *source_p)
{
	hook_data hd = { .client = source_p, .arg1 = NULL, .arg2 = NULL };
	call_hook(doing_info_hook, &hd);
}


/* ---------------------------------------------------------------------------
 * Command handlers
 * --------------------------------------------------------------------------- */

/*
 * m_info — unprivileged users
 *   parv[1] optional target server
 *
 * Rate-limited to pace_wait seconds.  Sends technical server info and
 * credits.  The config table is reserved for opers.
 */
static void
m_info(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
       int parc, const char *parv[])
{
	static time_t last_used = 0;

	if ((last_used + ConfigFileEntry.pace_wait) > op_current_time()) {
		sendto_one(source_p, form_str(RPL_LOAD2HI),
			me.name, source_p->name, "INFO");
		sendto_one_numeric(source_p, RPL_ENDOFINFO, form_str(RPL_ENDOFINFO));
		return;
	}
	last_used = op_current_time();

	if (hunt_server(client_p, source_p, ":%s INFO :%s", 1, parc, parv) != HUNTED_ISME)
		return;

	info_spy(source_p);
	send_info_text(source_p);
	send_server_info(source_p);
	sendto_one_numeric(source_p, RPL_ENDOFINFO, form_str(RPL_ENDOFINFO));
}

/*
 * mo_info — IRC operators
 *   parv[1] optional target server
 *
 * No rate limit.  General opers additionally receive build-time info and
 * the full runtime config table.
 */
static void
mo_info(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
        int parc, const char *parv[])
{
	if (hunt_server(client_p, source_p, ":%s INFO :%s", 1, parc, parv) != HUNTED_ISME)
		return;

	info_spy(source_p);
	send_info_text(source_p);
	send_server_info(source_p);

	if (IsOperGeneral(source_p)) {
		send_build_info(source_p);
		send_conf_options(source_p);
	}

	sendto_one_numeric(source_p, RPL_ENDOFINFO, form_str(RPL_ENDOFINFO));
}
