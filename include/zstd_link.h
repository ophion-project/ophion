/*
 * ophion: next-generation ircd.
 * zstd_link.h: zstd streaming compression for server-to-server links.
 *
 * Compression is optional and negotiated per-link via:
 *   - connect{} block flag: compressed = yes;
 *   - server capability: CAP_ZSTD
 *   - handshake command: STARTCOMPRESS (last uncompressed line)
 *
 * After STARTCOMPRESS is sent, all subsequent outbound bytes are
 * zstd-compressed.  After STARTCOMPRESS is received, all subsequent
 * inbound bytes are decompressed before line parsing.
 *
 * Copyright (C) 2026 ophion development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#ifndef INCLUDED_zstd_link_h
#define INCLUDED_zstd_link_h

#ifdef HAVE_LIBZSTD

#include <zstd.h>

/* Default real-time compression level (1 = fastest with decent ratio).
 * Level 3 is used during burst (higher ratio, still fast).
 * Configurable via the connect{} block: compress_level = N; */
#define ZSTD_LINK_CLEVEL_REALTIME 1
#define ZSTD_LINK_CLEVEL_BURST    3

/* I/O buffer sizes for the zstd streaming path. */
#define ZSTD_LINK_INBUF_SIZE   (128 * 1024)
#define ZSTD_LINK_OUTBUF_SIZE  (ZSTD_COMPRESSBOUND(ZSTD_LINK_INBUF_SIZE) + 512)

struct Client;

/* Activate send-side compression (called just after sending STARTCOMPRESS). */
void zstd_link_activate_send(struct Client *client_p);

/* Activate recv-side decompression (called upon receiving STARTCOMPRESS). */
void zstd_link_activate_recv(struct Client *client_p);

/* Free both streams (called from free_local_client). */
void zstd_link_free(struct Client *client_p);

/*
 * zstd_send_queued - flush the send queue through zstd compression.
 *
 * Replaces the op_sendbuf_flush() loop in send_queued() for server links
 * with active compression.  Returns the number of uncompressed bytes
 * consumed (> 0), 0 on EOF / disconnect, or -1 with errno on error
 * (including EAGAIN/EWOULDBLOCK for would-block).
 */
ssize_t zstd_send_queued(struct Client *client_p);

/*
 * zstd_recv_decompress - decompress a raw buffer received from the socket.
 *
 * Feeds `ilen` bytes from `ibuf` through the decompression stream and
 * writes up to `obuf_sz` decompressed bytes to `obuf`.
 * Returns decompressed byte count, or -1 on fatal error.
 */
int zstd_recv_decompress(struct Client *client_p,
                          const char *ibuf, int ilen,
                          char *obuf, int obuf_sz);

#endif /* HAVE_LIBZSTD */
#endif /* INCLUDED_zstd_link_h */
