/*
 * ophion: next-generation ircd.
 * msgpack_link.h: MessagePack framing for server-to-server links.
 *
 * Wire format
 * -----------
 *   Each IRC message is encoded as a length-prefixed frame:
 *
 *     ┌──────────────────┬──────────────────────────────────┐
 *     │ uint32 (big-end) │  msgpack fixarray(3) payload     │
 *     │  frame byte len  │  [origin|nil, command, [params]] │
 *     └──────────────────┴──────────────────────────────────┘
 *
 *   Framing is negotiated via the STARTMSGPACK server command, sent as the
 *   last plain-text line before switching.  Both sides must advertise the
 *   MSGPACK server capability (CAP_MSGPACK).
 *
 *   Benefits over plain IRC text:
 *     - O(1) frame boundary detection (no \r\n scan)
 *     - Structured fields eliminate re-parsing on the receiver
 *     - Slightly smaller wire size (no redundant delimiters)
 *
 * Copyright (C) 2026 ophion development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#ifndef INCLUDED_msgpack_link_h
#define INCLUDED_msgpack_link_h

/* 4-byte big-endian frame-length header prepended to every msgpack payload. */
#define MSGPACK_LINK_FRAME_HDR    4

/*
 * Generous upper bound for one encoded frame (4-byte header + payload).
 * A 512-byte IRC line maps to at most ~530 bytes of msgpack; 640 is safe.
 */
#define MSGPACK_LINK_MAX_PAYLOAD  640

/* Initial size of the per-client receive reassembly buffer. */
#define MSGPACK_LINK_RECV_BUF_INIT  (MSGPACK_LINK_MAX_PAYLOAD * 8)

struct Client;

/* Activate send-side msgpack framing (called just after sending STARTMSGPACK). */
void msgpack_link_activate_send(struct Client *client_p);

/* Activate recv-side msgpack framing (called upon receiving STARTMSGPACK). */
void msgpack_link_activate_recv(struct Client *client_p);

/* Free all msgpack resources (called from free_local_client). */
void msgpack_link_free(struct Client *client_p);

/*
 * msgpack_send_queued - encode and flush the send queue as msgpack frames.
 *
 * Pulls raw IRC text from the sendbuf, parses each \r\n-terminated line,
 * encodes it as a length-prefixed msgpack frame, and writes the frames
 * directly to the socket.
 *
 * Returns total raw bytes consumed from the sendbuf (> 0) on progress,
 * 0 on clean EOF, or -1 with errno on error / EAGAIN.
 */
ssize_t msgpack_send_queued(struct Client *client_p);

/*
 * msgpack_recv_consume - accumulate `ilen` raw bytes and decode complete
 * msgpack frames into IRC text lines for buf_recvq.
 *
 * Returns 0 on success or -1 on fatal decode error.
 */
int msgpack_recv_consume(struct Client *client_p, const char *ibuf, int ilen);

#endif /* INCLUDED_msgpack_link_h */
