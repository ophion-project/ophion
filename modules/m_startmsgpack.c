/*
 * ophion: next-generation ircd.
 * m_startmsgpack.c: STARTMSGPACK server-to-server command.
 *
 * When a server sends STARTMSGPACK, all bytes it sends after that line
 * are MessagePack-framed rather than plain \r\n-delimited IRC text.
 * We activate recv-side framing immediately upon receiving the command.
 * If we have not yet activated our own send-side framing (i.e. we are
 * the passive/accepting end of the link), we send STARTMSGPACK back and
 * activate the send side too, so both ends switch simultaneously.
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
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "logger.h"
#include "send.h"
#include "s_serv.h"
#include "msgpack_link.h"

static const char startmsgpack_desc[] =
	"Handles STARTMSGPACK for MessagePack server-link framing negotiation";

static void ms_startmsgpack(struct MsgBuf *msgbuf_p, struct Client *client_p,
                             struct Client *source_p, int parc, const char *parv[]);

struct Message startmsgpack_msgtab = {
	"STARTMSGPACK", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, {ms_startmsgpack, 0}, mg_ignore, mg_ignore, mg_ignore}
};

mapi_clist_av1 startmsgpack_clist[] = { &startmsgpack_msgtab, NULL };

DECLARE_MODULE_AV2(startmsgpack, NULL, NULL,
                   startmsgpack_clist, NULL, NULL, NULL, NULL,
                   startmsgpack_desc);

static void
ms_startmsgpack(struct MsgBuf *msgbuf_p, struct Client *client_p,
                struct Client *source_p, int parc, const char *parv[])
{
	(void)msgbuf_p; (void)source_p; (void)parc; (void)parv;

	if(!IsServer(client_p))
		return;

	if(client_p->localClient == NULL)
		return;

	if(client_p->localClient->msgpack_recv_active)
		return;  /* already active — ignore duplicate */

	/* All subsequent bytes from this peer are MessagePack-framed. */
	msgpack_link_activate_recv(client_p);
	ilog(L_SERVER, "msgpack framing activated (recv) for %s", client_p->name);

	/*
	 * If we haven't started our own send-side framing yet (this server
	 * connected to us rather than us connecting to them), activate it now
	 * so both ends switch at the same time.
	 */
	if(!client_p->localClient->msgpack_send_active &&
	   IsCapable(client_p, CAP_MSGPACK)
#ifdef HAVE_LIBZSTD
	   && !client_p->localClient->zstd_send_active
#endif
	   )
	{
		sendto_one(client_p, "STARTMSGPACK");
		msgpack_link_activate_send(client_p);
		ilog(L_SERVER, "msgpack framing activated (send) for %s", client_p->name);
	}
}
