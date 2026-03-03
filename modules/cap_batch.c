/*
 * ophion: an advanced internet relay chat daemon.
 * cap_batch.c: implement the IRCv3 batch capability.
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

/*
 * The batch capability (https://ircv3.net/specs/extensions/batch) allows
 * the server to group multiple related messages together.  Clients that
 * advertise the capability understand BATCH start/end markers and can
 * process the enclosed messages as a logical unit.
 *
 * Server-side helpers for starting and ending a batch are provided as
 * inline functions in cap_batch.h.  This module registers the client
 * capability; other modules use the helpers to emit batched output.
 *
 * Client-sent BATCH commands are silently ignored; clients are not
 * permitted to initiate batches toward the server in this implementation.
 */

#include "stdinc.h"
#include "modules.h"
#include "client.h"
#include "ircd.h"
#include "send.h"
#include "s_serv.h"
#include "numeric.h"
#include "msg.h"
#include "parse.h"

static const char cap_batch_desc[] =
	"Provides the batch client capability";

static void m_batch(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message batch_msgtab = {
	"BATCH", 0, 0, 0, 0,
	{mg_unreg, {m_batch, 0}, mg_ignore, mg_ignore, mg_ignore, {m_batch, 0}}
};

mapi_clist_av1 cap_batch_clist[] = { &batch_msgtab, NULL };

DECLARE_MODULE_AV2(cap_batch, NULL, NULL, cap_batch_clist, NULL, NULL, NULL,
                   NULL, cap_batch_desc);

/*
 * m_batch
 *
 * Clients are not permitted to send BATCH to the server in this
 * implementation.  Silently discard any such message.
 */
static void
m_batch(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
        int parc, const char *parv[])
{
	(void)msgbuf_p;
	(void)client_p;
	(void)source_p;
	(void)parc;
	(void)parv;
	/* no-op: clients cannot initiate batches */
}
