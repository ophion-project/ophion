/*
 *  ircd-ratbox: A slightly useful ircd.
 *  m_die.c: Kills off this server.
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
 *  $Id: m_die.c 98 2005-09-11 03:37:47Z nenolod $
 */

#include "stdinc.h"
#include "client.h"
#include "ircd.h"
#include "match.h"
#include "numeric.h"
#include "logger.h"
#include "s_conf.h"
#include "send.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "s_newconf.h"
#include "hash.h"

static const char die_desc[] =
	"Provides the DIE command to allow an operator to shutdown a server";

static void mo_die(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void me_die(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void do_die(struct Client *, const char *);

static struct Message die_msgtab = {
	"DIE", 0, 0, 0, 0,
	{mg_unreg, mg_not_oper, mg_ignore, mg_ignore, {me_die, 1}, {mo_die, 0}}
};

mapi_clist_av1 die_clist[] = { &die_msgtab, NULL };

DECLARE_MODULE_AV2(die, NULL, NULL, die_clist, NULL, NULL, NULL, NULL, die_desc);

/*
 * do_die - shared shutdown path, reached from both mo_die and me_die.
 *
 * Validates that parv[1] matches our server name, then calls ircd_shutdown().
 * This name check prevents a misrouted DIE from taking down the wrong server.
 */
static void __attribute__((cold))
do_die(struct Client *restrict source_p, const char *restrict servername)
{
	if (irccmp(servername, me.name)) {
		sendto_one_notice(source_p, ":Mismatch on /die %s", me.name);
		return;
	}

	ircd_shutdown(get_client_name(source_p, HIDE_IP));
}

/*
 * mo_die - DIE handler for local IRC operators.
 *      parv[1] = target server name (must match us or be routed away)
 *      parv[2] = optional remote server to forward the DIE to
 */
static void __attribute__((cold))
mo_die(struct MsgBuf *msgbuf_p __unused, struct Client *client_p __unused,
       struct Client *source_p, int parc, const char *parv[])
{
	if (__builtin_expect(!IsOperDie(source_p), 0)) {
		sendto_one(source_p, form_str(ERR_NOPRIVS),
		           me.name, source_p->name, "die");
		return;
	}

	if (parc < 2 || EmptyString(parv[1])) {
		sendto_one_notice(source_p, ":Need server name /die %s",
		                  me.name);
		return;
	}

	/* Optional remote routing: "DIE servername targetserver". */
	if (parc > 2) {
		struct Client *const server_p = find_server(NULL, parv[2]);
		if (server_p == NULL) {
			sendto_one_numeric(source_p, ERR_NOSUCHSERVER,
			                   form_str(ERR_NOSUCHSERVER), parv[2]);
			return;
		}

		if (!IsMe(server_p)) {
			sendto_one(server_p, ":%s ENCAP %s DIE %s",
			           source_p->name, parv[2], parv[1]);
			return;
		}
	}

	do_die(source_p, parv[1]);
}

/*
 * me_die - DIE handler for remotely-encapsulated DIE (ENCAP DIE).
 *
 * Requires that the originating oper has an appropriate shared{} block
 * permitting remote shutdown of this server.
 */
static void __attribute__((cold))
me_die(struct MsgBuf *msgbuf_p __unused, struct Client *client_p __unused,
       struct Client *source_p, int parc, const char *parv[])
{
	if (!find_shared_conf(source_p->username, source_p->host,
	                      source_p->servptr->name, SHARED_DIE)) {
		sendto_one_notice(source_p,
		    ":*** You do not have an appropriate shared block to "
		    "remotely shut down this server.");
		return;
	}

	do_die(source_p, parv[1]);
}
