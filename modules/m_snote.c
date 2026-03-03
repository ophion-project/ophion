/*
 * ophion: an advanced internet relay chat daemon.
 * m_snote.c: SNOTE server-to-server server notice forwarding.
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
#include "hash.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "s_serv.h"
#include "send.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "snomask.h"

static const char snote_desc[] =
	"Provides the SNOTE command for server-to-server server notice delivery";

static void me_snote(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message snote_msgtab = {
	"SNOTE", 0, 0, 0, 0,
	{mg_ignore, mg_not_oper, mg_ignore, mg_ignore, {me_snote, 3}, mg_ignore}
};

mapi_clist_av1 snote_clist[] = { &snote_msgtab, NULL };

DECLARE_MODULE_AV2(snote, NULL, NULL, snote_clist, NULL, NULL, NULL, NULL, snote_desc);

/*
 * me_snote
 *      parv[1] = snomask letter
 *      parv[2] = message text
 *
 * Delivers a server notice from a remote server to local opers
 * watching the corresponding snomask.  Only accepted from servers.
 * Exactly 3 parameters are required; extra parameters are a protocol violation.
 */
static void
me_snote(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	if (parc > 3)
		return;

	if (!IsServer(source_p))
		return;

	sendto_realops_snomask_from(
		snomask_modes[(unsigned char)*parv[1]],
		L_ALL, source_p, "%s", parv[2]);
}
