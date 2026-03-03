/*
 * ophion: an advanced internet relay chat daemon.
 * m_tginfo.c: TGINFO target-change status propagation.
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
#include "match.h"
#include "hash.h"
#include "ircd.h"
#include "numeric.h"
#include "send.h"
#include "msg.h"
#include "modules.h"
#include "s_newconf.h"

static const char tginfo_desc[] =
	"Processes target-change excess notifications from remote servers (TGINFO)";

static void me_tginfo(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message tginfo_msgtab = {
	"TGINFO", 0, 0, 0, 0,
	{mg_unreg, mg_ignore, mg_ignore, mg_ignore, {me_tginfo, 2}, mg_ignore}
};

mapi_clist_av1 tginfo_clist[] = { &tginfo_msgtab, NULL };

DECLARE_MODULE_AV2(tginfo, NULL, NULL, tginfo_clist, NULL, NULL, NULL, NULL, tginfo_desc);

/*
 * me_tginfo
 *      parv[1] = remaining target count (0 = exhausted; reserved for future use)
 *
 * Received from a remote server when one of its users has exceeded the
 * target-change limit.  Records the IP in the tgchange list and notifies
 * local opers if this is the first notification for that user.
 */
static void
me_tginfo(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	if (!IsPerson(source_p))
		return;

	int remaining = atoi(parv[1]);
	if (remaining != 0)
		return;

	if (!EmptyString(source_p->sockhost) && strcmp(source_p->sockhost, "0") != 0)
		add_tgchange(source_p->sockhost);

	if (!IsTGExcessive(source_p))
	{
		SetTGExcessive(source_p);
		sendto_realops_snomask_from(SNO_BOTS, L_ALL, source_p->servptr,
			"Excessive target change from %s (%s@%s)",
			source_p->name, source_p->username, source_p->orighost);
	}
}
