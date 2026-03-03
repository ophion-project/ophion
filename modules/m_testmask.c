/*
 * ophion: an advanced internet relay chat daemon.
 * m_testmask.c: TESTMASK command for counting clients matching a hostmask.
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
#include "logger.h"
#include "s_serv.h"
#include "send.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"

static const char testmask_desc[] =
	"Provides TESTMASK to count local and global clients matching a user@host mask";

static void mo_testmask(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message testmask_msgtab = {
	"TESTMASK", 0, 0, 0, 0,
	{mg_unreg, mg_not_oper, mg_ignore, mg_ignore, mg_ignore, {mo_testmask, 2}}
};

mapi_clist_av1 testmask_clist[] = { &testmask_msgtab, NULL };

DECLARE_MODULE_AV2(testmask, NULL, NULL, testmask_clist, NULL, NULL, NULL, NULL, testmask_desc);

static const char *hidden_ip = "255.255.255.255";
static const char *spoofed_ip = "0";

/*
 * mo_testmask
 *      parv[1] = [nick!]user@host mask
 *      parv[2] = optional GECOS glob
 */
static void
mo_testmask(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	struct Client *target_p;
	char *nick, *username, *hostname;
	char *gecos = NULL;
	const char *sockhost;
	int local_count = 0, global_count = 0;
	op_dlink_node *ptr;

	nick = LOCAL_COPY(parv[1]);
	collapse(nick);

	hostname = strchr(nick, '@');
	if (hostname == NULL)
	{
		sendto_one_notice(source_p, ":Invalid parameters");
		return;
	}
	*hostname++ = '\0';

	username = strchr(nick, '!');
	if (username == NULL)
	{
		username = nick;
		nick = NULL;
	}
	else
		*username++ = '\0';

	if (EmptyString(username) || EmptyString(hostname))
	{
		sendto_one_notice(source_p, ":Invalid parameters");
		return;
	}

	if (parc > 2 && !EmptyString(parv[2]))
	{
		gecos = LOCAL_COPY(parv[2]);
		collapse_esc(gecos);
	}

	OP_DLINK_FOREACH(ptr, global_client_list.head)
	{
		target_p = ptr->data;

		if (!IsPerson(target_p))
			continue;

		if (EmptyString(target_p->sockhost))
			sockhost = hidden_ip;
		else if (!show_ip(source_p, target_p))
			sockhost = spoofed_ip;
		else
			sockhost = target_p->sockhost;

		if (!(match(username, target_p->username) &&
		      (match(hostname, target_p->host) ||
		       match(hostname, target_p->orighost) ||
		       match(hostname, sockhost) ||
		       match_ips(hostname, sockhost))))
			continue;

		if (nick && !match(nick, target_p->name))
			continue;

		if (gecos && !match_esc(gecos, target_p->info))
			continue;

		if (MyClient(target_p))
			local_count++;
		else
			global_count++;
	}

	sendto_one(source_p, form_str(RPL_TESTMASKGECOS),
		me.name, source_p->name,
		local_count, global_count,
		nick ? nick : "*", username, hostname,
		gecos ? gecos : "*");
}
