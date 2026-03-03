/*
 * ophion: an advanced internet relay chat daemon.
 * m_sendbans.c: sends all permanent resvs and xlines to given server.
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
#include "client.h"
#include "ircd.h"
#include "match.h"
#include "numeric.h"
#include "s_conf.h"
#include "s_serv.h"
#include "s_newconf.h"
#include "send.h"
#include "msg.h"
#include "hash.h"
#include "modules.h"
#include "messages.h"
#include "op_radixtree.h"

static const char sendbands_desc[] =
	"Adds the ability to send all permanent RESVs and XLINEs to given server";

static void mo_sendbans(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[]);

struct Message sendbans_msgtab = {
	"SENDBANS", 0, 0, 0, 0,
	{mg_unreg, mg_not_oper, mg_ignore, mg_ignore, mg_ignore, {mo_sendbans, 2}}
};

mapi_clist_av1 sendbans_clist[] = {
	&sendbans_msgtab,
	NULL
};

DECLARE_MODULE_AV2(sendbans, NULL, NULL, sendbans_clist, NULL, NULL, NULL, NULL, sendbands_desc);

static const char *
expand_xline(const char *mask)
{
	static char buf[512];

	if (!strchr(mask, ' '))
		return mask;
	if (strlen(mask) > 250)
		return NULL;

	const char *p = mask;
	char *q = buf;
	while (*p != '\0')
	{
		if (*p == ' ')
		{
			*q++ = '\\';
			*q++ = 's';
		}
		else
		{
			*q++ = *p;
		}
		p++;
	}
	*q = '\0';
	return buf;
}

static void
mo_sendbans(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	if (!IsOperRemoteBan(source_p))
	{
		sendto_one(source_p, form_str(ERR_NOPRIVS), me.name, source_p->name, "remoteban");
		return;
	}
	if (!IsOperXline(source_p))
	{
		sendto_one(source_p, form_str(ERR_NOPRIVS), me.name, source_p->name, "xline");
		return;
	}
	if (!IsOperResv(source_p))
	{
		sendto_one(source_p, form_str(ERR_NOPRIVS), me.name, source_p->name, "resv");
		return;
	}

	const char *const target = parv[1];
	int count = 0;
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, global_serv_list.head)
	{
		struct Client *server_p = ptr->data;
		if (!IsMe(server_p) && match(target, server_p->name))
			count++;
	}

	if (count == 0)
	{
		sendto_one_numeric(source_p, ERR_NOSUCHSERVER, form_str(ERR_NOSUCHSERVER), target);
		return;
	}

	sendto_realops_snomask(SNO_GENERAL, L_NETWIDE,
		"%s!%s@%s is sending resvs and xlines to %s",
		source_p->name, source_p->username, source_p->host, target);

	struct ConfItem *aconf;

	OP_DLINK_FOREACH(ptr, resv_conf_list.head)
	{
		aconf = ptr->data;
		if (aconf->hold)
			continue;
		sendto_match_servs(source_p, target, CAP_ENCAP, NOCAPS,
			"ENCAP %s RESV 0 %s 0 :%s",
			target, aconf->host, aconf->passwd);
	}

	struct op_radixtree_iteration_state state;
	OP_RADIXTREE_FOREACH(aconf, &state, resv_tree)
	{
		if (aconf->hold)
			continue;
		sendto_match_servs(source_p, target, CAP_ENCAP, NOCAPS,
			"ENCAP %s RESV 0 %s 0 :%s",
			target, aconf->host, aconf->passwd);
	}

	OP_DLINK_FOREACH(ptr, xline_conf_list.head)
	{
		aconf = ptr->data;
		if (aconf->hold)
			continue;
		const char *const mask2 = expand_xline(aconf->host);
		if (mask2 == NULL)
		{
			sendto_one_notice(source_p, ":Skipping xline [%s]", aconf->host);
			continue;
		}
		sendto_match_servs(source_p, target, CAP_ENCAP, NOCAPS,
			"ENCAP %s XLINE 0 %s 2 :%s",
			target, mask2, aconf->passwd);
	}
}
