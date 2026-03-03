/*
 * ophion: an advanced internet relay chat daemon.
 * m_encap.c: TS6 ENCAP routing facility.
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
#include "send.h"
#include "channel.h"
#include "client.h"
#include "defaults.h"
#include "ircd.h"
#include "numeric.h"
#include "s_serv.h"
#include "hash.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"

static const char encap_desc[] = "Provides the TS6 ENCAP routing facility";

static void ms_encap(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message encap_msgtab = {
	"ENCAP", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, {ms_encap, 3}, {ms_encap, 3}, mg_ignore, mg_ignore}
};

mapi_clist_av1 encap_clist[] = { &encap_msgtab, NULL };

DECLARE_MODULE_AV2(encap, NULL, NULL, encap_clist, NULL, NULL, NULL, NULL, encap_desc);

/*
 * ms_encap
 *
 * parv[1] - destination server mask
 * parv[2] - subcommand
 * parv[3..parc-1] - subcommand parameters
 *
 * Reassembles the ENCAP argument list and routes it to matching servers.
 * If the destination mask matches this server, the subcommand is also
 * dispatched locally.
 */
static void
ms_encap(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	char buf[BUFSIZE];
	char *pos = buf;
	int remaining = (int)sizeof(buf);
	int written;

	for (int i = 1; i < parc - 1; i++)
	{
		written = snprintf(pos, (size_t)remaining, "%s ", parv[i]);
		if (written < 0 || written >= remaining)
			return;
		pos += written;
		remaining -= written;
	}

	if (parc == 3)
		snprintf(pos, (size_t)remaining, "%s", parv[2]);
	else
		snprintf(pos, (size_t)remaining, ":%s", parv[parc - 1]);

	buf[sizeof(buf) - 1] = '\0';

	sendto_match_servs(source_p, parv[1], CAP_ENCAP, NOCAPS, "ENCAP %s", buf);

	if (match(parv[1], me.name))
		handle_encap(msgbuf_p, client_p, source_p, parv[2], parc - 2, parv + 2);
}
