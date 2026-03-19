/*
 * ophion: next-generation ircd.
 * zstd_link.c: zstd streaming compression for server-to-server links.
 *
 * Copyright (C) 2026 ophion development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#include "stdinc.h"

#ifdef HAVE_LIBZSTD

#include <zstd.h>
#include "client.h"
#include "send.h"
#include "logger.h"
#include "s_stats.h"
#include "zstd_link.h"
#include "msgpack_link.h"

/* ---- lifecycle ----------------------------------------------------------- */

void
zstd_link_activate_send(struct Client *client_p)
{
	struct LocalUser *lc = client_p->localClient;

	if(lc->zstd_cstream != NULL)
		return; /* already active */

	/* Transport invariant: zstd and msgpack are mutually exclusive. */
	if(lc->msgpack_send_active || lc->msgpack_recv_active)
	{
		ilog(L_SERVER,
		     "TRANSPORT INVARIANT VIOLATED: zstd activate_send on "
		     "msgpack-active link %s — dropping link",
		     client_p->name);
		exit_client(client_p, client_p, &me,
		            "Transport state machine violation");
		return;
	}

	lc->zstd_cstream = ZSTD_createCStream();
	if(lc->zstd_cstream == NULL)
	{
		ilog(L_SERVER, "zstd_link: ZSTD_createCStream failed for %s",
		     client_p->name);
		return;
	}

	size_t rc = ZSTD_initCStream(lc->zstd_cstream, ZSTD_LINK_CLEVEL_REALTIME);
	if(ZSTD_isError(rc))
	{
		ilog(L_SERVER, "zstd_link: ZSTD_initCStream error for %s: %s",
		     client_p->name, ZSTD_getErrorName(rc));
		ZSTD_freeCStream(lc->zstd_cstream);
		lc->zstd_cstream = NULL;
		return;
	}

	lc->zstd_obuf = op_malloc(ZSTD_LINK_OUTBUF_SIZE);
	lc->zstd_obuf_sz = ZSTD_LINK_OUTBUF_SIZE;
	lc->zstd_plain_drain = op_sendbuf_len(&lc->buf_sendq);
	lc->zstd_send_active = true;
}

void
zstd_link_activate_recv(struct Client *client_p)
{
	struct LocalUser *lc = client_p->localClient;

	if(lc->zstd_dstream != NULL)
		return;

	/* Transport invariant: zstd and msgpack are mutually exclusive. */
	if(lc->msgpack_send_active || lc->msgpack_recv_active)
	{
		ilog(L_SERVER,
		     "TRANSPORT INVARIANT VIOLATED: zstd activate_recv on "
		     "msgpack-active link %s — dropping link",
		     client_p->name);
		exit_client(client_p, client_p, &me,
		            "Transport state machine violation");
		return;
	}

	lc->zstd_dstream = ZSTD_createDStream();
	if(lc->zstd_dstream == NULL)
	{
		ilog(L_SERVER, "zstd_link: ZSTD_createDStream failed for %s",
		     client_p->name);
		return;
	}

	size_t rc = ZSTD_initDStream(lc->zstd_dstream);
	if(ZSTD_isError(rc))
	{
		ilog(L_SERVER, "zstd_link: ZSTD_initDStream error for %s: %s",
		     client_p->name, ZSTD_getErrorName(rc));
		ZSTD_freeDStream(lc->zstd_dstream);
		lc->zstd_dstream = NULL;
		return;
	}

	lc->zstd_recv_active = true;
}

void
zstd_link_free(struct Client *client_p)
{
	struct LocalUser *lc = client_p->localClient;
	if(lc == NULL)
		return;

	if(lc->zstd_cstream != NULL)
	{
		ZSTD_freeCStream(lc->zstd_cstream);
		lc->zstd_cstream = NULL;
	}
	if(lc->zstd_dstream != NULL)
	{
		ZSTD_freeDStream(lc->zstd_dstream);
		lc->zstd_dstream = NULL;
	}

	op_free(lc->zstd_obuf);
	lc->zstd_obuf      = NULL;
	lc->zstd_obuf_sz   = 0;
	lc->zstd_pending     = 0;
	lc->zstd_plain_drain = 0;
	lc->zstd_send_active = false;
	lc->zstd_recv_active = false;
}

/* ---- send path ----------------------------------------------------------- */

/*
 * zstd_send_queued - drain the send queue through the zstd compressor.
 *
 * We pull raw IRC bytes from the sendbuf in chunks of up to INBUF_SIZE,
 * feed them through ZSTD_compressStream2 with ZSTD_e_flush so each call
 * produces a complete decodable frame, then write the compressed output
 * to the socket.
 *
 * EAGAIN / partial-write handling
 * --------------------------------
 * Compressed bytes are kept in lc->zstd_obuf[0..lc->zstd_pending).
 * On EAGAIN or a partial write we set lc->zstd_pending and return without
 * touching the raw sendbuf.  On the next call we flush those bytes FIRST
 * before compressing anything new.  This is critical: writing compressed
 * bytes back into the raw sendbuf (the old approach) caused them to be fed
 * through the compressor again on the next tick, producing garbage the
 * remote end cannot decompress.
 *
 * Returns total uncompressed bytes consumed (> 0) on progress,
 * 0 on clean EOF, or -1 with errno on error / EAGAIN.
 */
ssize_t
zstd_send_queued(struct Client *client_p)
{
	struct LocalUser *lc    = client_p->localClient;
	op_fde_t         *F     = lc->F;
	op_sendbuf_t     *sb    = &lc->buf_sendq;

	static char inbuf[ZSTD_LINK_INBUF_SIZE];

	/* ---- (1) Flush any compressed bytes left over from a previous EAGAIN. */
	if(lc->zstd_pending > 0)
	{
		ssize_t flushed = op_write(F, lc->zstd_obuf, lc->zstd_pending);
		if(flushed > 0)
		{
			ServerStats.is_zstd_bytes_comp += (unsigned long long)flushed;
			if((size_t)flushed < lc->zstd_pending)
			{
				/* Partial flush: shift remaining bytes to the front. */
				size_t remaining = lc->zstd_pending - (size_t)flushed;
				memmove(lc->zstd_obuf,
				        (char *)lc->zstd_obuf + flushed,
				        remaining);
				lc->zstd_pending = remaining;
				errno = EAGAIN;
				return -1;
			}
			lc->zstd_pending = 0;
			/* Fall through to compress and send more. */
		}
		else if(flushed == 0)
		{
			return 0;  /* EOF */
		}
		else /* flushed < 0 */
		{
			if(op_ignore_errno(errno))
			{
				errno = EAGAIN;
				return -1;
			}
			return flushed;  /* fatal error */
		}
	}

	/* ---- (1b) Flush pre-activation plain bytes before compressing.
	 *
	 * STARTCOMPRESS is queued in buf_sendq before zstd_send_active is set.
	 * If the socket was not immediately writable when it was sent, it stays
	 * in the buffer.  We must write those bytes as plain text (so the remote
	 * can parse the STARTCOMPRESS command) before compressing anything.
	 *
	 * We reuse zstd_obuf + zstd_pending for EAGAIN recovery so the existing
	 * flush path (phase 1 above) handles the retry automatically. */
	if(lc->zstd_plain_drain > 0)
	{
		if(op_sendbuf_len(sb) == 0)
		{
			errno = EWOULDBLOCK;
			return -1;
		}

		size_t to_drain = lc->zstd_plain_drain;
		if(to_drain > lc->zstd_obuf_sz)
			to_drain = lc->zstd_obuf_sz;

		size_t drained = op_sendbuf_drain_to_buf(sb, lc->zstd_obuf, to_drain);
		if(drained == 0)
		{
			errno = EWOULDBLOCK;
			return -1;
		}

		lc->zstd_plain_drain -= drained;

		ssize_t written = op_write(F, lc->zstd_obuf, drained);
		if(written > 0)
		{
			if((size_t)written < drained)
			{
				/* Partial write: keep unsent tail in zstd_obuf. */
				size_t remaining = drained - (size_t)written;
				memmove(lc->zstd_obuf,
				        (char *)lc->zstd_obuf + written,
				        remaining);
				lc->zstd_pending = remaining;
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
				/* EAGAIN: nothing written; stage bytes in zstd_obuf. */
				lc->zstd_pending = drained;
				errno = EAGAIN;
				return -1;
			}
			return written;
		}
	}

	if(op_sendbuf_len(sb) == 0)
	{
		errno = EWOULDBLOCK;
		return -1;
	}

	/* ---- (2) Drain raw IRC text from the sendbuf. */
	size_t inlen = op_sendbuf_drain_to_buf(sb, inbuf, sizeof(inbuf));
	if(inlen == 0)
	{
		errno = EWOULDBLOCK;
		return -1;
	}

	/* ---- (3) Compress into the per-client output buffer. */
	ZSTD_inBuffer  in  = { inbuf,         inlen,           0 };
	ZSTD_outBuffer out = { lc->zstd_obuf, lc->zstd_obuf_sz, 0 };

	size_t rc = ZSTD_compressStream2(lc->zstd_cstream, &out, &in,
	                                  ZSTD_e_flush);
	if(ZSTD_isError(rc))
	{
		ilog(L_SERVER, "zstd_link: compress error for %s: %s",
		     client_p->name, ZSTD_getErrorName(rc));
		errno = EIO;
		return -1;
	}

	if(out.pos == 0)
	{
		/* No compressed output (shouldn't happen with e_flush, but safe). */
		ServerStats.is_zstd_bytes_raw += (unsigned long long)inlen;
		return (ssize_t)inlen;
	}

	/* ---- (4) Write compressed bytes to socket. */
	ssize_t written = op_write(F, lc->zstd_obuf, out.pos);
	if(written <= 0)
	{
		if(written < 0 && op_ignore_errno(errno))
		{
			/* EAGAIN: stash compressed bytes in zstd_obuf in-place.
			 * Do NOT put them back into the raw sendbuf — that would
			 * feed them through the compressor again next tick. */
			lc->zstd_pending = out.pos;
			errno = EAGAIN;
			return -1;
		}
		return written;  /* EOF or fatal error */
	}

	ServerStats.is_zstd_bytes_raw  += (unsigned long long)inlen;
	ServerStats.is_zstd_bytes_comp += (unsigned long long)written;

	if((size_t)written < out.pos)
	{
		/* Partial write: keep the unsent tail for the next tick. */
		size_t remaining = out.pos - (size_t)written;
		memmove(lc->zstd_obuf,
		        (char *)lc->zstd_obuf + written,
		        remaining);
		lc->zstd_pending = remaining;
	}

	return (ssize_t)inlen;
}

/* ---- recv path ----------------------------------------------------------- */

/*
 * zstd_recv_decompress - decompress `ilen` bytes from `ibuf` into `obuf`.
 *
 * Feeds all input bytes through the decompression stream, writing
 * decompressed output to obuf (up to obuf_sz bytes per call).
 * Returns total decompressed bytes written, or -1 on fatal error.
 */
int
zstd_recv_decompress(struct Client *client_p,
                      const char *ibuf, int ilen,
                      char *obuf, int obuf_sz)
{
	/* Guard against negative byte counts: (size_t)(-1) = SIZE_MAX would
	 * cause ZSTD to attempt reading SIZE_MAX bytes from ibuf, corrupting
	 * memory far beyond the actual buffer. */
	if (ilen <= 0 || obuf_sz <= 0)
		return 0;

	struct LocalUser *lc = client_p->localClient;
	ZSTD_inBuffer     in = { ibuf, (size_t)ilen, 0 };
	int total_out = 0;

	while(in.pos < in.size)
	{
		/* Write into the remaining space in obuf. */
		ZSTD_outBuffer out = { obuf + total_out,
		                       (size_t)(obuf_sz - total_out), 0 };

		size_t rc = ZSTD_decompressStream(lc->zstd_dstream, &out, &in);
		if(ZSTD_isError(rc))
		{
			ilog(L_SERVER,
			     "zstd_link: decompress error for %s: %s",
			     client_p->name, ZSTD_getErrorName(rc));
			return -1;
		}

		total_out += (int)out.pos;

		/* If the output buffer is exhausted with input still remaining,
		 * we cannot continue safely — overwriting obuf would corrupt
		 * already-written decompressed bytes.  This should never happen
		 * in practice (obuf is sized at 4× the compress input buffer),
		 * but treat it as a fatal link error rather than silently
		 * dropping compressed bytes (which would corrupt the decompressor
		 * state and cause unpredictable crashes later). */
		if(total_out >= obuf_sz && in.pos < in.size)
		{
			ilog(L_SERVER,
			     "zstd_link: decompress output overflow for %s "
			     "(in %zu/%zu consumed, out %d/%d) — dropping link",
			     client_p->name,
			     in.pos, in.size, total_out, obuf_sz);
			return -1;
		}
	}

	return total_out;
}

#endif /* HAVE_LIBZSTD */
