/*
 * ophion: next-generation ircd.
 * m_startcompress.c: STARTCOMPRESS server-to-server command.
 *
 * When a server sends STARTCOMPRESS, all bytes it sends after that line
 * are zstd-compressed.  We activate recv-side decompression and, if we
 * haven't already started our own compression, activate send-side too.
 *
 * Copyright (C) 2026 ophion development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#include "stdinc.h"
#include "client.h"
#include "send.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "logger.h"
#include "s_serv.h"
#include "s_newconf.h"
#include "zstd_link.h"
#include "msgpack_link.h"

static const char startcompress_desc[] =
	"Handles STARTCOMPRESS for zstd server-link compression negotiation";

static void ms_startcompress(struct MsgBuf *msgbuf_p, struct Client *client_p,
                              struct Client *source_p, int parc, const char *parv[]);

struct Message startcompress_msgtab = {
	"STARTCOMPRESS", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, mg_ignore, {ms_startcompress, 0}, mg_ignore, mg_ignore}
};

mapi_clist_av1 startcompress_clist[] = { &startcompress_msgtab, NULL };

DECLARE_MODULE_AV2(startcompress, NULL, NULL,
                   startcompress_clist, NULL, NULL, NULL, NULL,
                   startcompress_desc);

static void
ms_startcompress(struct MsgBuf *msgbuf_p, struct Client *client_p,
                 struct Client *source_p, int parc, const char *parv[])
{
#ifndef HAVE_LIBZSTD
	(void)msgbuf_p; (void)client_p; (void)source_p; (void)parc; (void)parv;
	/* Built without zstd — ignore; remote shouldn't have sent this. */
	return;
#else
	if(!IsServer(client_p))
		return;

	if(client_p->localClient == NULL)
		return;

	if(client_p->localClient->zstd_recv_active)
		return; /* already active — ignore duplicate */

	/* Mutual exclusion: if msgpack framing is already active on this
	 * link (in either direction), layering zstd on top would make it
	 * impossible to know how to decode incoming bytes.  Drop the link. */
	if(client_p->localClient->msgpack_recv_active ||
	   client_p->localClient->msgpack_send_active)
	{
		ilog(L_SERVER,
		     "STARTCOMPRESS from %s rejected: msgpack framing already active",
		     client_p->name);
		exit_client(client_p, client_p, &me,
		            "Transport conflict: STARTCOMPRESS after STARTMSGPACK");
		return;
	}

	/* All subsequent bytes from this server will be zstd-compressed. */
	zstd_link_activate_recv(client_p);
	ilog(L_SERVER, "zstd compression activated (recv) for %s",
	     client_p->name);

	/* If we haven't started our own send-side compression yet (this server
	 * connected to us rather than us to them), activate it now. */
	if(!client_p->localClient->zstd_send_active &&
	   IsCapable(client_p, CAP_ZSTD) &&
	   client_p->localClient->att_sconf != NULL &&
	   ServerConfCompressed(client_p->localClient->att_sconf))
	{
		sendto_one(client_p, "STARTCOMPRESS");
		zstd_link_activate_send(client_p);
		ilog(L_SERVER, "zstd compression activated (send) for %s",
		     client_p->name);
	}
#endif
}
