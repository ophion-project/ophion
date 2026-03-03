/*
 * ophion: an advanced internet relay chat daemon.
 * m_scan.c: SCAN command for finding users by umode.
 *
 * Copyright (C) 2026 ophion development team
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
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301
 * USA
 */

#include "stdinc.h"
#include "class.h"
#include "hook.h"
#include "client.h"
#include "hash.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "s_serv.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "s_user.h"
#include "send.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "logger.h"

static const char scan_desc[] =
	"Provides the SCAN command to show users matching a given umode mask";

static void mo_scan(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void scan_umodes(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message scan_msgtab = {
	"SCAN", 0, 0, 0, 0,
	{mg_ignore, mg_not_oper, mg_ignore, mg_ignore, mg_ignore, {mo_scan, 2}}
};

mapi_clist_av1 scan_clist[] = { &scan_msgtab, NULL };

DECLARE_MODULE_AV2(scan, NULL, NULL, scan_clist, NULL, NULL, NULL, NULL, scan_desc);

typedef void (*scan_fn)(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct scan_subcmd
{
	const char *name;
	int admin_only;
	scan_fn handler;
};

static struct scan_subcmd scan_subcmds[] = {
	{ "UMODES", 0, scan_umodes },
	{ NULL, 0, NULL }
};

static const char *hidden_ip = "255.255.255.255";
static const char *spoofed_ip = "0";

/*
 * mo_scan
 *      parv[1] = subcommand (UMODES)
 *      parv[2..] = subcommand arguments
 */
static void
mo_scan(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	for (struct scan_subcmd *sub = scan_subcmds; sub->name != NULL; sub++)
	{
		if (!irccmp(sub->name, parv[1]))
		{
			if (sub->admin_only && !IsOperAdmin(source_p))
				return;
			sub->handler(msgbuf_p, client_p, source_p, parc, parv);
			return;
		}
	}

	sendto_one_notice(source_p, ":*** %s is not an implemented SCAN target", parv[1]);
}

static void
scan_umodes(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	unsigned int required_modes = 0, excluded_modes = 0;
	int what = MODE_ADD;
	bool list_users = true;
	int list_max = 500;
	int list_count = 0, total_count = 0;
	const char *mask = NULL;
	op_dlink_list *scan_list = &lclient_list;
	op_dlink_node *node;

	if (parc < 3)
	{
		if (MyClient(source_p))
			sendto_one(source_p, form_str(ERR_NEEDMOREPARAMS),
				me.name, source_p->name, "SCAN UMODES");
		return;
	}

	if (parv[2][0] != '+' && parv[2][0] != '-')
	{
		sendto_one_notice(source_p,
			":SCAN UMODES: umodes parameter must start with '+' or '-'");
		return;
	}

	for (const char *c = parv[2]; *c; c++)
	{
		switch (*c)
		{
		case '+':
			what = MODE_ADD;
			break;
		case '-':
			what = MODE_DEL;
			break;
		default:
		{
			int bit = user_modes[(unsigned char)*c];
			if (bit)
			{
				if (what == MODE_ADD)
					required_modes |= bit;
				else
					excluded_modes |= bit;
			}
			break;
		}
		}
	}

	for (int i = 3; i < parc; i++)
	{
		if (!irccmp(parv[i], "no-list"))
			list_users = false;
		else if (!irccmp(parv[i], "list"))
			list_users = true;
		else if (!irccmp(parv[i], "global"))
			scan_list = &global_client_list;
		else if (i < parc - 1)
		{
			if (!irccmp(parv[i], "list-max"))
				list_max = atoi(parv[++i]);
			else if (!irccmp(parv[i], "mask"))
				mask = parv[++i];
			else
			{
				sendto_one_notice(source_p, ":SCAN UMODES: invalid parameters");
				return;
			}
		}
		else
		{
			sendto_one_notice(source_p, ":SCAN UMODES: invalid parameters");
			return;
		}
	}

	/* Global scans require oper:spy. */
	if (scan_list == &global_client_list && list_users)
	{
		if (IsOperSpy(source_p))
		{
			if (!ConfigFileEntry.operspy_dont_care_user_info)
			{
				char logbuf[512];
				op_strlcpy(logbuf, "UMODES", sizeof(logbuf));
				for (int i = 2; i < parc; i++)
				{
					op_strlcat(logbuf, " ", sizeof(logbuf));
					op_strlcat(logbuf, parv[i], sizeof(logbuf));
				}
				report_operspy(source_p, "SCAN", logbuf);
			}
		}
		else
		{
			sendto_one(source_p, form_str(ERR_NOPRIVS),
				me.name, source_p->name, "oper_spy");
			return;
		}
	}

	OP_DLINK_FOREACH(node, scan_list->head)
	{
		struct Client *target_p = node->data;
		const char *sockhost;
		char maskbuf[BUFSIZE];

		if (!IsClient(target_p))
			continue;

		/* Must have all required modes and none of the excluded. */
		if ((target_p->umodes & required_modes) != required_modes)
			continue;
		if (target_p->umodes & excluded_modes)
			continue;

		if (EmptyString(target_p->sockhost))
			sockhost = hidden_ip;
		else if (!show_ip(source_p, target_p))
			sockhost = spoofed_ip;
		else
			sockhost = target_p->sockhost;

		if (mask != NULL)
		{
			snprintf(maskbuf, sizeof(maskbuf), "%s!%s@%s",
				target_p->name, target_p->username, target_p->host);
			if (!match(mask, maskbuf))
				continue;
		}

		if (list_users && (!list_max || list_count < list_max))
		{
			char modebuf[BUFSIZE];
			char *mp = modebuf;

			*mp++ = '+';
			for (int i = 0; i < 128; i++)
			{
				if (target_p->umodes & user_modes[i])
					*mp++ = (char)i;
			}
			*mp = '\0';

			list_count++;
			sendto_one_numeric(source_p, RPL_SCANUMODES,
				form_str(RPL_SCANUMODES),
				target_p->name, target_p->username,
				target_p->host, sockhost,
				target_p->servptr->name, modebuf,
				target_p->info);
		}
		total_count++;
	}

	sendto_one_numeric(source_p, RPL_SCANMATCHED,
		form_str(RPL_SCANMATCHED), total_count);
}
