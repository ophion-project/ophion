/*
 * Ophion IRC Server
 * modules/m_version.c — VERSION command
 *
 * Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 * Copyright (C) 1996-2002 Hybrid Development Team
 * Copyright (C) 2002-2005 ircd-ratbox development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#include <stdinc.h>
#include "client.h"
#include "ircd.h"
#include "numeric.h"
#include "s_conf.h"
#include "s_serv.h"
#include "supported.h"
#include "send.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"

static const char version_desc[] =
	"Provides the VERSION command to display server version information";

static void m_version(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void mo_version(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message version_msgtab = {
	"VERSION", 0, 0, 0, 0,
	{mg_unreg, {m_version, 0}, {mo_version, 0}, {mo_version, 0}, mg_ignore, {mo_version, 0}}
};

mapi_clist_av1 version_clist[] = { &version_msgtab, NULL };

DECLARE_MODULE_AV2(version, NULL, NULL, version_clist, NULL, NULL, NULL, NULL, version_desc);


/* ---------------------------------------------------------------------------
 * format_uptime — write "N days, N hours, N minutes, N seconds" into buf
 * --------------------------------------------------------------------------- */
static void
format_uptime(char *buf, size_t len)
{
	time_t uptime  = op_current_time() - startup_time;
	long   days    = uptime / 86400;
	long   hours   = (uptime % 86400) / 3600;
	long   minutes = (uptime % 3600) / 60;
	long   seconds = uptime % 60;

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
		snprintf(buf, len, "0 seconds");
}


/* ---------------------------------------------------------------------------
 * send_version_reply — emit the full VERSION response to source_p
 *
 * 351  — standard version line that IRC clients expect
 * 371  — human-readable detail lines (build, uptime, library)
 * 005  — ISUPPORT tokens
 * --------------------------------------------------------------------------- */
static void
send_version_reply(struct Client *source_p)
{
	char uptime[80];

	format_uptime(uptime, sizeof(uptime));

	/* RFC / IRCv3-compatible 351 line.
	 * Format: <version>(<commit>) <server> :<ts-level> <sid>
	 * Omit the cryptic confopts() letter-soup; all those features are
	 * always compiled in.  CUSTOM_BRANDING appends the upstream tag. */
#ifndef CUSTOM_BRANDING
	sendto_one(source_p, ":%s %d %s %s(%s) %s :TS%d SID:%s",
		me.name, RPL_VERSION, source_p->name,
		ircd_version, serno,
		me.name, TS_CURRENT, ServerInfo.sid);
#else
	sendto_one(source_p, ":%s %d %s %s(%s) %s :TS%d SID:%s [" PACKAGE_NAME " " PACKAGE_VERSION "]",
		me.name, RPL_VERSION, source_p->name,
		ircd_version, serno,
		me.name, TS_CURRENT, ServerInfo.sid);
#endif

	/* Human-readable detail lines. */
	sendto_one(source_p, ":%s %d %s :  %-9s %s (build #%s)",
		me.name, RPL_INFO, source_p->name,
		"Built:", creation, generation);
	sendto_one(source_p, ":%s %d %s :  %-9s %s",
		me.name, RPL_INFO, source_p->name,
		"Uptime:", uptime);
	sendto_one(source_p, ":%s %d %s :  %-9s %s",
		me.name, RPL_INFO, source_p->name,
		"Library:", op_lib_version());

	show_isupport(source_p);
}


/* ---------------------------------------------------------------------------
 * m_version — user handler (rate-limited, can target remote server)
 *      parv[1] = optional remote server name
 * --------------------------------------------------------------------------- */
static void
m_version(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
          int parc, const char *parv[])
{
	static time_t last_used = 0;

	if(parc > 1)
	{
		if((last_used + ConfigFileEntry.pace_wait) > op_current_time())
		{
			sendto_one(source_p, form_str(RPL_LOAD2HI),
				me.name, source_p->name, "VERSION");
			return;
		}
		last_used = op_current_time();

		if(hunt_server(client_p, source_p, ":%s VERSION :%s", 1, parc, parv) != HUNTED_ISME)
			return;
	}

	send_version_reply(source_p);
}


/* ---------------------------------------------------------------------------
 * mo_version — oper / server handler (no rate limit)
 *      parv[1] = optional remote server name
 * --------------------------------------------------------------------------- */
static void
mo_version(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
           int parc, const char *parv[])
{
	if(hunt_server(client_p, source_p, ":%s VERSION :%s", 1, parc, parv) == HUNTED_ISME)
		send_version_reply(source_p);
}
