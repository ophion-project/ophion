/*
 *  ircd-ratbox: A slightly useful ircd.
 *  m_squit.c: Makes a server quit.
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
 *  $Id: m_squit.c 698 2006-02-04 18:26:55Z jilles $
 */

#include "stdinc.h"
#include "client.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "s_conf.h"
#include "logger.h"
#include "s_serv.h"
#include "send.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "hash.h"
#include "s_newconf.h"

static const char squit_desc[] = "Provides the SQUIT command to cause a server to quit";

static void ms_squit(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void mo_squit(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message squit_msgtab = {
	"SQUIT", 0, 0, 0, 0,
	{mg_unreg, mg_not_oper, {ms_squit, 0}, {ms_squit, 0}, mg_ignore, {mo_squit, 2}}
};

mapi_clist_av1 squit_clist[] = { &squit_msgtab, NULL };

DECLARE_MODULE_AV2(squit, NULL, NULL, squit_clist, NULL, NULL, NULL, NULL, squit_desc);

/* Resolved SQUIT target, filled by find_squit(). */
struct squit_parms {
	const char    *server_name;
	struct Client *target_p;
};

static struct squit_parms *find_squit(struct Client *client_p,
                                      struct Client *source_p,
                                      const char *server);

/*
 * mo_squit - SQUIT handler for IRC operators.
 *      parv[1] = server name (glob supported)
 *      parv[2] = comment
 */
static void
mo_squit(struct MsgBuf *msgbuf_p, struct Client *restrict client_p,
         struct Client *restrict source_p, int parc, const char *parv[])
{
	const char *const comment =
		(parc > 2 && parv[2]) ? parv[2] : client_p->name;

	struct squit_parms *const found = find_squit(client_p, source_p, parv[1]);
	if (__builtin_expect(found == NULL, 0)) {
		sendto_one_numeric(source_p, ERR_NOSUCHSERVER,
		                   form_str(ERR_NOSUCHSERVER), parv[1]);
		return;
	}

	struct Client *const target_p = found->target_p;

	if (MyConnect(target_p)) {
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Received SQUIT %s from %s (%s)",
		    target_p->name,
		    get_client_name(source_p, HIDE_IP), comment);
		ilog(L_SERVER, "Received SQUIT %s from %s (%s)",
		     target_p->name,
		     log_client_name(source_p, HIDE_IP), comment);
	} else if (!IsOperRemote(source_p)) {
		sendto_one(source_p, form_str(ERR_NOPRIVS),
		           me.name, source_p->name, "remote");
		return;
	}

	exit_client(client_p, target_p, source_p, comment);
}

/*
 * ms_squit - SQUIT handler for server-to-server traffic.
 *      parv[1] = server name  (optional — defaults to client_p)
 *      parv[2] = comment
 */
static void __attribute__((hot))
ms_squit(struct MsgBuf *msgbuf_p, struct Client *restrict client_p,
         struct Client *restrict source_p, int parc, const char *parv[])
{
	const char *const comment =
		(parc > 2 && parv[2]) ? parv[2] : client_p->name;

	struct Client *target_p;

	if (parc < 2) {
		target_p = client_p;
	} else {
		target_p = find_server(NULL, parv[1]);
		if (target_p == NULL)
			return;
		if (IsMe(target_p))
			target_p = client_p;
		if (!IsServer(target_p))
			return;
	}

	if (target_p == client_p) {
		/* The link itself is closing. */
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
		    "Server %s closing link (%s)",
		    target_p->name, comment);
	} else if (MyConnect(target_p)) {
		/* A remote server is squit-ting one of our direct links. */
		sendto_wallops_flags(UMODE_WALLOP, &me,
		    "Remote SQUIT %s from %s (%s)",
		    target_p->name, source_p->name, comment);
		sendto_server(NULL, NULL, CAP_TS6, NOCAPS,
		    ":%s WALLOPS :Remote SQUIT %s from %s (%s)",
		    me.id, target_p->name, source_p->name, comment);
		ilog(L_SERVER, "SQUIT From %s : %s (%s)",
		     source_p->name, target_p->name, comment);
	}

	exit_client(client_p, target_p, source_p, comment);
}

/*
 * find_squit - locate the SQUIT target, handling glob patterns and the
 *              special case of an oper trying to squit us.
 *
 * Returns a pointer to a static struct on success, or NULL if no matching
 * server was found or the target is ourselves and the source is a client.
 */
static struct squit_parms *
find_squit(struct Client *restrict client_p,
           struct Client *restrict source_p,
           const char *restrict server)
{
	static struct squit_parms found;

	found.target_p     = NULL;
	found.server_name  = NULL;

	/* Walk global_serv_list with glob support. */
	struct Client *target_p = NULL;
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, global_serv_list.head) {
		struct Client *const p = ptr->data;
		if ((IsServer(p) || IsMe(p)) && match(server, p->name)) {
			target_p = p;
			break;
		}
	}

	if (target_p == NULL)
		return NULL;

	found.target_p    = target_p;
	found.server_name = server;

	/* Opers cannot squit us directly. */
	if (IsMe(target_p)) {
		if (IsClient(client_p)) {
			if (MyClient(client_p))
				sendto_one_notice(source_p,
				                  ":You are trying to squit me.");
			return NULL;
		}
		/* Server-sourced: redirect to the connecting link instead. */
		found.target_p    = client_p;
		found.server_name = client_p->name;
	}

	return (found.target_p != NULL) ? &found : NULL;
}
