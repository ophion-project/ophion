/*
 * ophion: next-generation ircd.
 * msgpack_link.c: MessagePack framing for server-to-server links.
 *
 * Wire format
 * -----------
 *   Each outbound IRC message is encoded as:
 *
 *     ┌──────────────────┬──────────────────────────────────────┐
 *     │ uint32 big-endian│  msgpack fixarray(3)                 │
 *     │  payload length  │  [origin|nil, command, [param, ...]] │
 *     └──────────────────┴──────────────────────────────────────┘
 *
 *   The msgpack payload always has the shape fixarray(3):
 *     [0]  origin  — fixstr / str8, or nil if the message has no prefix
 *     [1]  command — fixstr / str8 (IRC verb)
 *     [2]  params  — fixarray(n) of fixstr / str8 / str16
 *                    (corresponds to para[1..n_para-1])
 *
 *   On the receive side, incoming bytes are accumulated in a per-client
 *   reassembly buffer.  Complete frames are decoded back to IRC text and
 *   handed to op_linebuf_parse(), which feeds the existing parser pipeline
 *   unchanged.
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
#include "logger.h"
#include "msgbuf.h"
#include "msgpack_link.h"

/* ---- msgpack encode helpers ---------------------------------------------- */

/*
 * Encode a C string as a msgpack str object into out[0..out_cap).
 * Uses fixstr (len ≤ 31), str8 (len ≤ 255), or str16 (len ≤ 65535).
 * Returns bytes written, or -1 if the buffer is too small / string too long.
 */
static int
mp_encode_str(uint8_t *out, size_t out_cap, const char *s, size_t len)
{
	if(len <= 31)
	{
		if(1 + len > out_cap)
			return -1;
		out[0] = (uint8_t)(0xa0u | len);
		memcpy(out + 1, s, len);
		return (int)(1 + len);
	}
	if(len <= 255)
	{
		if(2 + len > out_cap)
			return -1;
		out[0] = 0xd9u;   /* str8 */
		out[1] = (uint8_t)len;
		memcpy(out + 2, s, len);
		return (int)(2 + len);
	}
	if(len <= 65535)
	{
		if(3 + len > out_cap)
			return -1;
		out[0] = 0xdau;   /* str16 */
		out[1] = (uint8_t)(len >> 8);
		out[2] = (uint8_t)(len & 0xffu);
		memcpy(out + 3, s, len);
		return (int)(3 + len);
	}
	return -1;  /* unreachably long for an IRC field */
}

/*
 * Encode a parsed IRC message as a msgpack fixarray(3) into out[0..out_cap).
 * Returns bytes written, or -1 on buffer overflow.
 */
static int
mp_encode_msg(uint8_t *out, size_t out_cap, const struct MsgBuf *m)
{
	size_t pos = 0;

#define NEED(n)  do { if(pos + (size_t)(n) > out_cap) return -1; } while(0)
#define PUT1(b)  do { NEED(1); out[pos++] = (uint8_t)(b); } while(0)

	PUT1(0x93u);  /* fixarray(3) */

	/* [0] origin or nil */
	if(m->origin != NULL)
	{
		size_t olen = strlen(m->origin);
		int r = mp_encode_str(out + pos, out_cap - pos, m->origin, olen);
		if(r < 0)
			return -1;
		pos += (size_t)r;
	}
	else
	{
		PUT1(0xc0u);  /* nil */
	}

	/* [1] command */
	{
		size_t clen = strlen(m->cmd);
		int r = mp_encode_str(out + pos, out_cap - pos, m->cmd, clen);
		if(r < 0)
			return -1;
		pos += (size_t)r;
	}

	/* [2] params fixarray (para[1..n_para-1]) */
	size_t n_params = (m->n_para > 0) ? (m->n_para - 1) : 0;
	if(n_params > 15)
		n_params = 15;  /* clamp to fixarray limit (MAXPARA == 15) */
	PUT1(0x90u | n_params);

	for(size_t i = 1; i <= n_params; i++)
	{
		const char *p   = m->para[i] ? m->para[i] : "";
		size_t      plen = strlen(p);
		int r = mp_encode_str(out + pos, out_cap - pos, p, plen);
		if(r < 0)
			return -1;
		pos += (size_t)r;
	}

#undef PUT1
#undef NEED

	return (int)pos;
}

/* ---- msgpack decode helpers ---------------------------------------------- */

/*
 * Decode a msgpack str object starting at buf[*pos].
 * Advances *pos past the consumed bytes.
 * Sets *out_s to point into buf (no copy) and *out_len to the string length.
 * Returns 0 on success, -1 on format error.
 */
static int
mp_decode_str(const uint8_t *buf, size_t buflen, size_t *pos,
              const char **out_s, size_t *out_len)
{
	if(*pos >= buflen)
		return -1;

	uint8_t tag = buf[(*pos)++];
	size_t  len;

	if((tag & 0xe0u) == 0xa0u)       /* fixstr */
		len = tag & 0x1fu;
	else if(tag == 0xd9u)             /* str8 */
	{
		if(*pos >= buflen)
			return -1;
		len = buf[(*pos)++];
	}
	else if(tag == 0xdau)             /* str16 */
	{
		if(*pos + 2 > buflen)
			return -1;
		len = ((size_t)buf[*pos] << 8) | (size_t)buf[*pos + 1];
		*pos += 2;
	}
	else
		return -1;  /* unexpected msgpack type */

	if(*pos + len > buflen)
		return -1;

	*out_s    = (const char *)(buf + *pos);
	*out_len  = len;
	*pos     += len;
	return 0;
}

/*
 * Decode a complete msgpack payload back to an IRC text line.
 *
 * Writes the reconstructed ":origin CMD param ... :lastparam\r\n" line into
 * out[0..out_cap).  Returns the line length (including \r\n), or -1 on error.
 */
static int
mp_decode_to_irc(const uint8_t *buf, size_t buflen,
                 char *out, size_t out_cap)
{
	size_t pos = 0;
	char  *p   = out;
	char  *end = out + out_cap - 2;  /* reserve 2 bytes for final \r\n */

#define OUT_STR(s, l) do {                                           \
	if((size_t)((end) - (p)) < (l)) return -1;                  \
	memcpy(p, (s), (l));                                         \
	p += (l);                                                    \
} while(0)
#define OUT_CH(c) do { if(p >= end) return -1; *p++ = (char)(c); } while(0)

	/* Expect fixarray(3). */
	if(pos >= buflen || buf[pos++] != 0x93u)
		return -1;

	/* [0] origin — nil or str */
	if(pos >= buflen)
		return -1;
	if(buf[pos] == 0xc0u)
	{
		pos++;  /* nil — no prefix on this message */
	}
	else
	{
		const char *origin;
		size_t      olen;
		if(mp_decode_str(buf, buflen, &pos, &origin, &olen) < 0)
			return -1;
		OUT_CH(':');
		OUT_STR(origin, olen);
		OUT_CH(' ');
	}

	/* [1] command */
	{
		const char *cmd;
		size_t      clen;
		if(mp_decode_str(buf, buflen, &pos, &cmd, &clen) < 0)
			return -1;
		OUT_STR(cmd, clen);
	}

	/* [2] params fixarray */
	if(pos >= buflen)
		return -1;
	uint8_t pt = buf[pos++];
	if((pt & 0xf0u) != 0x90u)
		return -1;  /* must be fixarray */
	size_t n_params = pt & 0x0fu;

	for(size_t i = 0; i < n_params; i++)
	{
		const char *param;
		size_t      plen;
		if(mp_decode_str(buf, buflen, &pos, &param, &plen) < 0)
			return -1;
		OUT_CH(' ');
		if(i == n_params - 1)
			OUT_CH(':');  /* trailing param marker */
		OUT_STR(param, plen);
	}

	/* Terminate with CRLF. */
	*p++ = '\r';
	*p++ = '\n';

#undef OUT_STR
#undef OUT_CH

	return (int)(p - out);
}

/* ---- lifecycle ----------------------------------------------------------- */

void
msgpack_link_activate_send(struct Client *client_p)
{
	struct LocalUser *lc = client_p->localClient;

#ifdef HAVE_LIBZSTD
	/* Transport invariant: msgpack and zstd are mutually exclusive. */
	if(lc->zstd_send_active || lc->zstd_recv_active)
	{
		ilog(L_SERVER,
		     "TRANSPORT INVARIANT VIOLATED: msgpack activate_send on "
		     "zstd-active link %s — dropping link",
		     client_p->name);
		exit_client(client_p, client_p, &me,
		            "Transport state machine violation");
		return;
	}
#endif

	lc->msgpack_plain_drain = op_sendbuf_len(&lc->buf_sendq);
	lc->msgpack_send_active = true;
}

void
msgpack_link_activate_recv(struct Client *client_p)
{
	struct LocalUser *lc = client_p->localClient;

	if(lc->msgpack_recv_active)
		return;

#ifdef HAVE_LIBZSTD
	/* Transport invariant: msgpack and zstd are mutually exclusive. */
	if(lc->zstd_send_active || lc->zstd_recv_active)
	{
		ilog(L_SERVER,
		     "TRANSPORT INVARIANT VIOLATED: msgpack activate_recv on "
		     "zstd-active link %s — dropping link",
		     client_p->name);
		exit_client(client_p, client_p, &me,
		            "Transport state machine violation");
		return;
	}
#endif

	lc->msgpack_recv_buf = op_malloc(MSGPACK_LINK_RECV_BUF_INIT);
	lc->msgpack_recv_cap = MSGPACK_LINK_RECV_BUF_INIT;
	lc->msgpack_recv_len = 0;
	lc->msgpack_recv_active = true;
}

void
msgpack_link_free(struct Client *client_p)
{
	struct LocalUser *lc = client_p->localClient;
	if(lc == NULL)
		return;

	op_free(lc->msgpack_send_tail);
	lc->msgpack_send_tail     = NULL;
	lc->msgpack_send_tail_len = 0;

	op_free(lc->msgpack_send_pbuf);
	lc->msgpack_send_pbuf     = NULL;
	lc->msgpack_send_pbuf_len = 0;
	lc->msgpack_send_pbuf_off = 0;

	op_free(lc->msgpack_recv_buf);
	lc->msgpack_recv_buf = NULL;
	lc->msgpack_recv_len = 0;
	lc->msgpack_recv_cap = 0;

	lc->msgpack_send_active  = false;
	lc->msgpack_recv_active  = false;
	lc->msgpack_plain_drain  = 0;
}

/* ---- send path ----------------------------------------------------------- */

/*
 * How many raw bytes to drain from the sendbuf per tick.
 * Must leave room in inbuf for up to one tail fragment (BUFSIZE bytes).
 */
#define MSGPACK_DRAIN_SIZE  (128 * 1024)

/*
 * Encode one \r\n-terminated IRC line in `line[0..linelen)` as a
 * length-prefixed msgpack frame, appending to obuf[opos..ocap).
 *
 * The line is modified in-place by msgbuf_parse().
 * Returns the number of bytes appended to obuf, or 0 to skip the line.
 */
static size_t
encode_one_line(char *line, size_t linelen,
                uint8_t *obuf, size_t opos, size_t ocap)
{
	/* Strip trailing \r\n. */
	while(linelen > 0 &&
	      (line[linelen - 1] == '\n' || line[linelen - 1] == '\r'))
		linelen--;

	if(linelen == 0)
		return 0;

	line[linelen] = '\0';

	struct MsgBuf m;
	msgbuf_init(&m);
	if(msgbuf_parse(&m, line) != 0)
		return 0;  /* malformed — skip */

	size_t avail = ocap - opos;
	if(avail < MSGPACK_LINK_FRAME_HDR + 4)
		return 0;  /* not enough room even for header */

	int plen = mp_encode_msg(obuf + opos + MSGPACK_LINK_FRAME_HDR,
	                          avail - MSGPACK_LINK_FRAME_HDR, &m);
	if(plen <= 0)
		return 0;

	/* Prepend the 4-byte big-endian frame length. */
	uint32_t u = (uint32_t)plen;
	obuf[opos + 0] = (uint8_t)(u >> 24);
	obuf[opos + 1] = (uint8_t)(u >> 16);
	obuf[opos + 2] = (uint8_t)(u >>  8);
	obuf[opos + 3] = (uint8_t)(u & 0xffu);

	return (size_t)(MSGPACK_LINK_FRAME_HDR + plen);
}

/*
 * msgpack_send_queued - drain the send queue through the msgpack encoder.
 *
 * We pull raw IRC text from the sendbuf, parse each \r\n-delimited line,
 * encode it as a length-prefixed msgpack frame, and write the frames to
 * the socket.  Any partial line at the end of the drained chunk is saved
 * in msgpack_send_tail for the next call.
 *
 * EAGAIN / partial-write handling
 * --------------------------------
 * On EAGAIN or a partial write, encoded frames that could not be sent are
 * stored in lc->msgpack_send_pbuf (lazily allocated).  On the next call we
 * flush that buffer FIRST before encoding anything new.  This is critical:
 * writing encoded msgpack frames back into the raw IRC sendbuf (the old
 * approach) caused them to be scanned for \n boundaries and re-encoded as
 * if they were IRC text, silently dropping every frame and corrupting the
 * link.
 *
 * Returns total raw bytes consumed from the sendbuf (> 0) on progress,
 * 0 on clean EOF, or -1 with errno on error / EAGAIN.
 */
ssize_t
msgpack_send_queued(struct Client *client_p)
{
	struct LocalUser *lc = client_p->localClient;
	op_fde_t         *F  = lc->F;
	op_sendbuf_t     *sb = &lc->buf_sendq;

	/* ---- (1) Flush any encoded frames left over from a previous EAGAIN. */
	if(lc->msgpack_send_pbuf != NULL)
	{
		size_t  remaining = lc->msgpack_send_pbuf_len - lc->msgpack_send_pbuf_off;
		ssize_t sent = op_write(F,
		                        lc->msgpack_send_pbuf + lc->msgpack_send_pbuf_off,
		                        remaining);
		if(sent > 0)
		{
			lc->msgpack_send_pbuf_off += (size_t)sent;
			if(lc->msgpack_send_pbuf_off < lc->msgpack_send_pbuf_len)
			{
				/* Partial flush — still blocked. */
				errno = EAGAIN;
				return -1;
			}
			/* Fully flushed — release the pending buffer. */
			op_free(lc->msgpack_send_pbuf);
			lc->msgpack_send_pbuf     = NULL;
			lc->msgpack_send_pbuf_len = 0;
			lc->msgpack_send_pbuf_off = 0;
			/* Fall through to encode and send more. */
		}
		else if(sent == 0)
		{
			return 0;  /* EOF */
		}
		else /* sent < 0 */
		{
			if(op_ignore_errno(errno))
			{
				errno = EAGAIN;
				return -1;
			}
			return sent;  /* fatal error */
		}
	}

	/* ---- (1b) Flush pre-activation plain bytes before encoding.
	 *
	 * STARTMSGPACK is queued in buf_sendq before msgpack_send_active is set.
	 * If the socket was not immediately writable, it remains in the buffer
	 * and would otherwise be msgpack-encoded, making it unparseable.
	 * Drain those bytes as plain text first, reusing msgpack_send_pbuf for
	 * EAGAIN recovery (phase 1 above handles it transparently). */
	if(lc->msgpack_plain_drain > 0)
	{
		if(op_sendbuf_len(sb) == 0)
		{
			errno = EWOULDBLOCK;
			return -1;
		}

		static char plain_buf[MSGPACK_DRAIN_SIZE];
		size_t to_drain = lc->msgpack_plain_drain;
		if(to_drain > sizeof(plain_buf))
			to_drain = sizeof(plain_buf);

		size_t drained = op_sendbuf_drain_to_buf(sb, plain_buf, to_drain);
		if(drained == 0)
		{
			errno = EWOULDBLOCK;
			return -1;
		}

		lc->msgpack_plain_drain -= drained;

		ssize_t written = op_write(F, plain_buf, drained);
		if(written > 0)
		{
			if((size_t)written < drained)
			{
				/* Partial write: stage remainder in msgpack_send_pbuf. */
				size_t remaining = drained - (size_t)written;
				uint8_t *pbuf = op_malloc(remaining);
				memcpy(pbuf, plain_buf + written, remaining);
				lc->msgpack_send_pbuf     = pbuf;
				lc->msgpack_send_pbuf_len = remaining;
				lc->msgpack_send_pbuf_off = 0;
				errno = EAGAIN;
				return -1;
			}
			return (ssize_t)drained;
		}
		else if(written == 0)
		{
			return 0;
		}
		else
		{
			if(op_ignore_errno(errno))
			{
				/* EAGAIN: stage all drained bytes in msgpack_send_pbuf. */
				uint8_t *pbuf = op_malloc(drained);
				memcpy(pbuf, plain_buf, drained);
				lc->msgpack_send_pbuf     = pbuf;
				lc->msgpack_send_pbuf_len = drained;
				lc->msgpack_send_pbuf_off = 0;
				errno = EAGAIN;
				return -1;
			}
			return written;
		}
	}

	if(op_sendbuf_len(sb) == 0 && lc->msgpack_send_tail_len == 0)
	{
		errno = EWOULDBLOCK;
		return -1;
	}

	/*
	 * Static buffers — this is a single-threaded IRCd, mirroring zstd_link.c.
	 * inbuf  holds tail from previous call + freshly drained bytes.
	 * obuf   holds the encoded msgpack frames ready to write.
	 */
	static char    inbuf[MSGPACK_DRAIN_SIZE + BUFSIZE + 1];
	static uint8_t obuf[(MSGPACK_DRAIN_SIZE + BUFSIZE) * 2];

	size_t tail = lc->msgpack_send_tail_len;

	/* Restore any partial line saved from the last call. */
	if(tail > 0)
		memcpy(inbuf, lc->msgpack_send_tail, tail);

	/* Drain new bytes from the sendbuf. */
	size_t in_room = sizeof(inbuf) - tail - 1;
	size_t drained = op_sendbuf_len(sb) > 0
	                 ? op_sendbuf_drain_to_buf(sb, inbuf + tail, in_room)
	                 : 0;

	size_t total_in = tail + drained;
	if(total_in == 0)
	{
		errno = EWOULDBLOCK;
		return -1;
	}
	inbuf[total_in] = '\0';

	/* Encode all complete (\n-terminated) lines into obuf. */
	size_t opos       = 0;
	size_t line_start = 0;

	for(size_t i = 0; i < total_in; i++)
	{
		if(inbuf[i] != '\n')
			continue;

		/* Check we have room for at least one max-size frame. */
		if(sizeof(obuf) - opos < (size_t)(MSGPACK_LINK_FRAME_HDR + MSGPACK_LINK_MAX_PAYLOAD))
			break;

		size_t frame = encode_one_line(inbuf + line_start,
		                               i - line_start + 1,
		                               obuf, opos, sizeof(obuf));
		opos      += frame;
		line_start = i + 1;
	}

	/* Save any trailing partial line for the next call. */
	size_t leftover = total_in - line_start;
	if(leftover > 0)
	{
		if(lc->msgpack_send_tail == NULL)
			lc->msgpack_send_tail = op_malloc(BUFSIZE + 1);
		if(leftover <= BUFSIZE)
		{
			memmove(lc->msgpack_send_tail, inbuf + line_start, leftover);
			lc->msgpack_send_tail_len = leftover;
		}
		else
		{
			/* Shouldn't happen (IRC lines ≤ 512 bytes); drop if so. */
			lc->msgpack_send_tail_len = 0;
		}
	}
	else
	{
		lc->msgpack_send_tail_len = 0;
	}

	if(opos == 0)
	{
		errno = EAGAIN;
		return -1;
	}

	/* ---- (2) Write all encoded frames to the socket. */
	ssize_t written = op_write(F, obuf, opos);
	if(written <= 0)
	{
		if(written < 0 && op_ignore_errno(errno))
		{
			/* EAGAIN: store encoded frames in the pending buffer.
			 * Do NOT put them back into the raw IRC sendbuf — that
			 * would feed them through the encoder again next tick. */
			lc->msgpack_send_pbuf = op_malloc(opos);
			memcpy(lc->msgpack_send_pbuf, obuf, opos);
			lc->msgpack_send_pbuf_len = opos;
			lc->msgpack_send_pbuf_off = 0;
			errno = EAGAIN;
		}
		return written;
	}

	if((size_t)written < opos)
	{
		/* Partial write: save the unsent tail in the pending buffer. */
		size_t unsent = opos - (size_t)written;
		lc->msgpack_send_pbuf = op_malloc(unsent);
		memcpy(lc->msgpack_send_pbuf, obuf + written, unsent);
		lc->msgpack_send_pbuf_len = unsent;
		lc->msgpack_send_pbuf_off = 0;
	}

	return (ssize_t)(drained + tail);
}

/* ---- receive path -------------------------------------------------------- */

/*
 * Grow the receive reassembly buffer to fit at least `needed` more bytes.
 * op_realloc() never returns NULL (it calls op_outofmemory() on failure).
 */
static void
recv_buf_grow(struct LocalUser *lc, size_t needed)
{
	size_t required = lc->msgpack_recv_len + needed;
	if(required <= lc->msgpack_recv_cap)
		return;

	size_t new_cap = lc->msgpack_recv_cap;
	while(new_cap < required)
	{
		size_t doubled = new_cap * 2;
		if(doubled < new_cap)          /* overflow: clamp and stop */
		{
			new_cap = SIZE_MAX;
			break;
		}
		new_cap = doubled;
	}

	lc->msgpack_recv_buf = op_realloc(lc->msgpack_recv_buf, new_cap);
	lc->msgpack_recv_cap = new_cap;
}

/*
 * msgpack_recv_consume - accumulate raw bytes and dispatch decoded IRC lines.
 *
 * Appends `ilen` bytes from `ibuf` to the per-client reassembly buffer,
 * then consumes as many complete msgpack frames as are available, decoding
 * each back to an IRC text line and feeding it into the linebuf parser.
 *
 * Returns 0 on success, -1 on a fatal decode error (caller should
 * call error_exit_client).
 */
int
msgpack_recv_consume(struct Client *client_p, const char *ibuf, int ilen)
{
	/* Guard against callers passing 0 or negative byte counts.
	 * A negative ilen cast to size_t becomes SIZE_MAX, which would
	 * trigger recv_buf_grow to allocate SIZE_MAX bytes (→ op_outofmemory)
	 * and then memcpy SIZE_MAX bytes from ibuf, corrupting the heap. */
	if (ilen <= 0)
		return 0;

	struct LocalUser *lc = client_p->localClient;

	/* Append new bytes to the reassembly buffer. */
	recv_buf_grow(lc, (size_t)ilen);
	memcpy(lc->msgpack_recv_buf + lc->msgpack_recv_len, ibuf, (size_t)ilen);
	lc->msgpack_recv_len += (size_t)ilen;

	/* Decode as many complete frames as possible. */
	static char irc_line[BUFSIZE + 4];

	while(lc->msgpack_recv_len >= MSGPACK_LINK_FRAME_HDR)
	{
		const uint8_t *rb = (const uint8_t *)lc->msgpack_recv_buf;

		/* Read the 4-byte big-endian frame length. */
		uint32_t frame_len =
			((uint32_t)rb[0] << 24) |
			((uint32_t)rb[1] << 16) |
			((uint32_t)rb[2] <<  8) |
			((uint32_t)rb[3]);

		if(frame_len > MSGPACK_LINK_MAX_PAYLOAD)
		{
			ilog(L_SERVER,
			     "msgpack_link: oversized frame (%u bytes) from %s — closing link",
			     (unsigned)frame_len, client_p->name);
			return -1;
		}

		size_t total_frame = MSGPACK_LINK_FRAME_HDR + (size_t)frame_len;
		if(lc->msgpack_recv_len < total_frame)
			break;  /* incomplete frame — wait for more data */

		/* Decode payload → IRC text → linebuf. */
		int irc_len = mp_decode_to_irc(rb + MSGPACK_LINK_FRAME_HDR,
		                               (size_t)frame_len,
		                               irc_line, sizeof(irc_line));
		if(irc_len > 0)
			op_linebuf_parse(&client_p->localClient->buf_recvq,
			                 irc_line, irc_len,
			                 0 /* binary=0: server links always registered */);

		/* Slide the remaining bytes to the front of the buffer. */
		size_t remaining = lc->msgpack_recv_len - total_frame;
		if(remaining > 0)
			memmove(lc->msgpack_recv_buf,
			        lc->msgpack_recv_buf + total_frame,
			        remaining);
		lc->msgpack_recv_len = remaining;
	}

	return 0;
}
