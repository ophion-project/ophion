/*
 * ophion: an advanced internet relay chat daemon.
 * m_certfp.c: CERTFP server-to-server command for TLS certificate fingerprints.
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

static const char certfp_desc[] =
	"Provides the CERTFP facility used by servers to propagate TLS certificate fingerprints";

static void me_certfp(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message certfp_msgtab = {
	"CERTFP", 0, 0, 0, 0,
	{mg_unreg, mg_ignore, mg_ignore, mg_ignore, {me_certfp, 2}, mg_ignore}
};

mapi_clist_av1 certfp_clist[] = { &certfp_msgtab, NULL };

DECLARE_MODULE_AV2(certfp, NULL, NULL, certfp_clist, NULL, NULL, NULL, NULL, certfp_desc);

/*
 * me_certfp
 *      parv[1] = certificate fingerprint string
 *
 * Sets the certfp field on the target user to the supplied fingerprint.
 * Called when a remote server propagates a user's certificate fingerprint.
 */
static void
me_certfp(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	if (!IsPerson(source_p))
		return;

	op_free(source_p->certfp);
	source_p->certfp = NULL;

	if (!EmptyString(parv[1]))
		source_p->certfp = op_strdup(parv[1]);
}
