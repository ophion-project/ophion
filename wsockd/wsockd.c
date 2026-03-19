/*
 *  wsockd.c: The ophion WebSocket helper daemon
 *  Copyright (C) 2007 Aaron Sethman <androsyn@ratbox.org>
 *  Copyright (C) 2007 ircd-ratbox development team
 *  Copyright (C) 2016, 2020 Ariadne Conill <ariadne@dereferenced.org>
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301
 *  USA
 */

#include "stdinc.h"
#include "sha1.h"

#define MAXPASSFD 4
#ifndef READBUF_SIZE
#define READBUF_SIZE 16384
#endif

/* Outbound WebSocket threshold above which we pause reading from the plain side */
#define CORK_THRESHOLD 4096

/* Maximum size of the HTTP upgrade request we will accumulate */
#define WS_MAX_HEADER_SIZE 4096

#define WEBSOCKET_SERVER_KEY "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define WEBSOCKET_ANSWER_STRING_1 "HTTP/1.1 101 Switching Protocols\r\nAccess-Control-Allow-Origin: *\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
#define WEBSOCKET_ANSWER_STRING_2 "\r\n\r\n"

/* RFC 6455 close codes used internally */
#define WS_CLOSE_NORMAL         1000
#define WS_CLOSE_PROTOCOL_ERROR 1002
#define WS_CLOSE_TOO_LARGE      1009

static void setup_signals(void);
static pid_t ppid;

/* -------------------------------------------------------------------------
 * Endian-neutral helpers for the binary IPC protocol.
 * The protocol transfers uint32_t values in native byte order between
 * processes on the same host, so a plain memcpy is correct and portable.
 * ------------------------------------------------------------------------- */
static inline uint32_t
unpack_uint32(const uint8_t *buf)
{
	uint32_t x;
	memcpy(&x, buf, sizeof(x));
	return x;
}

static inline void
pack_uint32(uint8_t *buf, uint32_t x)
{
	memcpy(buf, &x, sizeof(x));
}

/* -------------------------------------------------------------------------
 * Data structures
 * ------------------------------------------------------------------------- */

typedef struct {
	op_dlink_node  node;
	uint8_t       *buf;
	size_t         buflen;
	op_fde_t      *F[MAXPASSFD];
	int            nfds;
} mod_ctl_buf_t;

typedef struct {
	op_fde_t      *F;
	op_fde_t      *F_pipe;
	op_dlink_list  readq;
	op_dlink_list  writeq;
} mod_ctl_t;

static mod_ctl_t *mod_ctl;

typedef struct {
	op_dlink_node   node;
	mod_ctl_t      *ctl;

	rawbuf_head_t  *modbuf_out;
	rawbuf_head_t  *modbuf_in;

	buf_head_t      plainbuf_out;
	buf_head_t      plainbuf_in;

	uint32_t        id;

	op_fde_t       *mod_fd;
	op_fde_t       *plain_fd;
	uint64_t        mod_out;
	uint64_t        mod_in;
	uint64_t        plain_in;
	uint64_t        plain_out;
	uint8_t         flags;

	/* HTTP upgrade accumulation — allocated lazily, freed after handshake */
	char           *hs_buf;
	size_t          hs_len;
} conn_t;

/* -------------------------------------------------------------------------
 * WebSocket frame structures (RFC 6455)
 * ------------------------------------------------------------------------- */

#define WEBSOCKET_OPCODE_TEXT_FRAME  0x1
#define WEBSOCKET_OPCODE_CLOSE_FRAME 0x8
#define WEBSOCKET_OPCODE_PING_FRAME  0x9
#define WEBSOCKET_OPCODE_PONG_FRAME  0xA

#define WEBSOCKET_MASK_LENGTH 4
#define WEBSOCKET_MAX_UNEXTENDED_PAYLOAD_DATA_LENGTH 126

typedef struct {
	uint8_t opcode_rsv_fin;       /* opcode: 4, rsv1: 1, rsv2: 1, rsv3: 1, fin: 1 */
	uint8_t payload_length_mask;  /* payload_length: 7, mask: 1 */
} ws_frame_hdr_t;

#define WEBSOCKET_FRAME_HDR_INIT ((ws_frame_hdr_t) { 0, 0 })

typedef struct {
	ws_frame_hdr_t header;
	uint16_t       payload_length_extended;
} ws_frame_ext_t;

#define WEBSOCKET_FRAME_EXT_INIT ((ws_frame_ext_t) { WEBSOCKET_FRAME_HDR_INIT, 0 })

typedef struct {
	ws_frame_hdr_t header;
	uint64_t       payload_length_extended;
} ws_frame_ext2_t;

static inline void
ws_frame_set_opcode(ws_frame_hdr_t *header, int opcode)
{
	header->opcode_rsv_fin &= ~0xF;
	header->opcode_rsv_fin |= opcode & 0xF;
}

static inline void
ws_frame_set_fin(ws_frame_hdr_t *header, int fin)
{
	header->opcode_rsv_fin &= ~(0x1 << 7);
	header->opcode_rsv_fin |= (fin << 7) & (0x1 << 7);
}

/* -------------------------------------------------------------------------
 * Connection flag bits and typed accessors
 * ------------------------------------------------------------------------- */

#define FLAG_CORK       0x01
#define FLAG_DEAD       0x02
#define FLAG_WSOCK      0x04
#define FLAG_KEYED      0x08
#define FLAG_SENT_CLOSE 0x10  /* we sent a CLOSE frame; don't send another */

static inline bool conn_is_cork(const conn_t *c)       { return c->flags & FLAG_CORK; }
static inline bool conn_is_dead(const conn_t *c)        { return c->flags & FLAG_DEAD; }
static inline bool conn_is_keyed(const conn_t *c)       { return c->flags & FLAG_KEYED; }
static inline bool conn_is_sent_close(const conn_t *c)  { return c->flags & FLAG_SENT_CLOSE; }

static inline void conn_set_cork(conn_t *c)             { c->flags |= FLAG_CORK; }
static inline void conn_set_dead(conn_t *c)             { c->flags |= FLAG_DEAD; }
static inline void conn_set_ws(conn_t *c)               { c->flags |= FLAG_WSOCK; }
static inline void conn_set_keyed(conn_t *c)            { c->flags |= FLAG_KEYED; }
static inline void conn_set_sent_close(conn_t *c)       { c->flags |= FLAG_SENT_CLOSE; }

static inline void conn_clear_cork(conn_t *c)           { c->flags &= ~FLAG_CORK; }

/* -------------------------------------------------------------------------
 * Connection hash table
 * ------------------------------------------------------------------------- */

#define CONN_HASH_SIZE 2000

static op_dlink_list connid_hash_table[CONN_HASH_SIZE];
static op_dlink_list dead_list;

static inline op_dlink_list *
connid_hash(uint32_t id)
{
	return &connid_hash_table[id % CONN_HASH_SIZE];
}

/* -------------------------------------------------------------------------
 * Forward declarations
 * ------------------------------------------------------------------------- */

static void close_conn(conn_t *conn, bool wait_plain, const char *fmt, ...);
static void conn_mod_read_cb(op_fde_t *fd, void *data);
static void conn_plain_read_cb(op_fde_t *fd, void *data);
static void conn_plain_process_recvq(conn_t *conn);
static void conn_plain_read_shutdown_cb(op_fde_t *fd, void *data);
static void mod_cmd_write_queue(mod_ctl_t *ctl, const void *data, size_t len);

static const char *remote_closed = "Remote host closed the connection";

/* -------------------------------------------------------------------------
 * Signal handling
 * ------------------------------------------------------------------------- */

#ifndef _WIN32
static void
dummy_handler(int sig)
{
	return;
}
#endif

static void
setup_signals(void)
{
#ifndef _WIN32
	struct sigaction act;

	act.sa_flags = 0;
	act.sa_handler = SIG_IGN;
	sigemptyset(&act.sa_mask);
	sigaddset(&act.sa_mask, SIGPIPE);
	sigaddset(&act.sa_mask, SIGALRM);
#ifdef SIGTRAP
	sigaddset(&act.sa_mask, SIGTRAP);
#endif

#ifdef SIGWINCH
	sigaddset(&act.sa_mask, SIGWINCH);
	sigaction(SIGWINCH, &act, 0);
#endif
	sigaction(SIGPIPE, &act, 0);
#ifdef SIGTRAP
	sigaction(SIGTRAP, &act, 0);
#endif

	act.sa_handler = dummy_handler;
	sigaction(SIGALRM, &act, 0);
#endif
}

static int
maxconn(void)
{
#if defined(RLIMIT_NOFILE) && defined(HAVE_SYS_RESOURCE_H)
	struct rlimit limit;
	if(!getrlimit(RLIMIT_NOFILE, &limit))
		return limit.rlim_cur;
#endif
	return MAXCONNECTIONS;
}

/* -------------------------------------------------------------------------
 * Connection management
 * ------------------------------------------------------------------------- */

static void
conn_add_id_hash(conn_t *conn, uint32_t id)
{
	conn->id = id;
	op_dlinkAdd(conn, &conn->node, connid_hash(id));
}

static void
free_conn(conn_t *conn)
{
	op_linebuf_donebuf(&conn->plainbuf_in);
	op_linebuf_donebuf(&conn->plainbuf_out);
	op_free_rawbuffer(conn->modbuf_in);
	op_free_rawbuffer(conn->modbuf_out);

	/* hs_buf is normally freed after a successful/failed handshake,
	 * but free it here too in case the connection died mid-handshake. */
	op_free(conn->hs_buf);
	op_free(conn);
}

static void
clean_dead_conns(void *unused)
{
	(void)unused;
	op_dlink_node *ptr, *next;
	OP_DLINK_FOREACH_SAFE(ptr, next, dead_list.head)
	{
		free_conn(ptr->data);
	}
	dead_list.tail = dead_list.head = NULL;
}

static void
close_conn(conn_t *conn, bool wait_plain, const char *fmt, ...)
{
	if(conn_is_dead(conn))
		return;

	if(conn_is_keyed(conn))
		conn_plain_process_recvq(conn);

	op_rawbuf_flush(conn->modbuf_out, conn->mod_fd);
	op_linebuf_flush(conn->plain_fd, &conn->plainbuf_out);
	op_close(conn->mod_fd);
	conn_set_dead(conn);

	op_dlinkDelete(&conn->node, connid_hash(conn->id));

	if(!wait_plain || fmt == NULL)
	{
		op_close(conn->plain_fd);
		op_dlinkAdd(conn, &conn->node, &dead_list);
		return;
	}

	op_setselect(conn->plain_fd, OP_SELECT_READ, conn_plain_read_shutdown_cb, conn);
	op_setselect(conn->plain_fd, OP_SELECT_WRITE, NULL, NULL);

	char reason[128];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(reason, sizeof(reason), fmt, ap);
	va_end(ap);

	uint8_t buf[256];
	buf[0] = 'D';
	pack_uint32(&buf[1], conn->id);
	op_strlcpy((char *)&buf[5], reason, sizeof(buf) - 5);
	mod_cmd_write_queue(conn->ctl, buf, strlen(reason) + 1 + 5);
}

static conn_t *
make_conn(mod_ctl_t *ctl, op_fde_t *mod_fd, op_fde_t *plain_fd)
{
	conn_t *conn = op_malloc(sizeof(conn_t));
	conn->ctl      = ctl;
	conn->mod_fd   = mod_fd;
	conn->plain_fd = plain_fd;
	conn->id       = (uint32_t)-1;
	op_set_nb(mod_fd);
	op_set_nb(plain_fd);

	op_linebuf_newbuf(&conn->plainbuf_in);
	op_linebuf_newbuf(&conn->plainbuf_out);

	conn->modbuf_in  = op_new_rawbuffer();
	conn->modbuf_out = op_new_rawbuffer();

	return conn;
}

static void
cleanup_bad_message(mod_ctl_t *ctl, mod_ctl_buf_t *ctlb)
{
	for(int i = 0; i < ctlb->nfds; i++)
		op_close(ctlb->F[i]);
}

/* -------------------------------------------------------------------------
 * IPC control channel
 * ------------------------------------------------------------------------- */

static void
mod_write_ctl(op_fde_t *F, void *data)
{
	mod_ctl_t *ctl = data;
	op_dlink_node *ptr, *next;

	OP_DLINK_FOREACH_SAFE(ptr, next, ctl->writeq.head)
	{
		mod_ctl_buf_t *ctl_buf = ptr->data;
		int retlen = op_send_fd_buf(ctl->F, ctl_buf->F, ctl_buf->nfds,
		                            ctl_buf->buf, ctl_buf->buflen, ppid);
		if(retlen > 0)
		{
			op_dlinkDelete(ptr, &ctl->writeq);
			for(int x = 0; x < ctl_buf->nfds; x++)
				op_close(ctl_buf->F[x]);
			op_free(ctl_buf->buf);
			op_free(ctl_buf);
		}
		if(retlen == 0 || (retlen < 0 && !op_ignore_errno(errno)))
			exit(0);
	}

	if(op_dlink_list_length(&ctl->writeq) > 0)
		op_setselect(ctl->F, OP_SELECT_WRITE, mod_write_ctl, ctl);
}

/* Maximum byte count accepted for any single outbound control message.
 * All legitimate messages are well under this (the largest is a 'D' dead-fd
 * notice: 5-byte header + up to 128-byte reason = 133 bytes).  Reject
 * anything larger to prevent a logic bug in a caller from causing a huge
 * allocation or a length/content mismatch in the receiver. */
#define MOD_CTL_MSG_MAX 1024

static void
mod_cmd_write_queue(mod_ctl_t *ctl, const void *data, size_t len)
{
	if(len == 0 || len > MOD_CTL_MSG_MAX)
	{
		fprintf(stderr, "wsockd: mod_cmd_write_queue: rejecting control message with invalid length %zu\n", len);
		return;
	}
	mod_ctl_buf_t *ctl_buf = op_malloc(sizeof(mod_ctl_buf_t));
	ctl_buf->buf    = op_malloc(len);
	ctl_buf->buflen = len;
	memcpy(ctl_buf->buf, data, len);
	ctl_buf->nfds = 0;
	op_dlinkAddTail(ctl_buf, &ctl_buf->node, &ctl->writeq);
	mod_write_ctl(ctl->F, ctl);
}

/* -------------------------------------------------------------------------
 * Data path: WebSocket (mod) side — write
 * ------------------------------------------------------------------------- */

static void
conn_mod_write_sendq(op_fde_t *fd, void *data)
{
	conn_t *conn = data;
	int retlen;

	if(conn_is_dead(conn))
		return;

	while((retlen = op_rawbuf_flush(conn->modbuf_out, fd)) > 0)
		conn->mod_out += retlen;

	if(retlen == 0)
	{
		close_conn(conn, true, "%s", remote_closed);
		return;
	}
	if(retlen < 0 && !op_ignore_errno(errno))
	{
		close_conn(conn, true, "Write error: %s", strerror(errno));
		return;
	}

	if(op_rawbuf_length(conn->modbuf_out) > 0)
		op_setselect(conn->mod_fd, OP_SELECT_WRITE, conn_mod_write_sendq, conn);
	else
		op_setselect(conn->mod_fd, OP_SELECT_WRITE, NULL, NULL);

	if(conn_is_cork(conn) && op_rawbuf_length(conn->modbuf_out) == 0)
	{
		conn_clear_cork(conn);
		conn_plain_read_cb(conn->plain_fd, conn);
	}
}

static void
conn_mod_write(conn_t *conn, const void *data, size_t len)
{
	if(conn_is_dead(conn))
		return;
	op_rawbuf_append(conn->modbuf_out, (void *)data, len);
}

static void
conn_mod_write_short_frame(conn_t *conn, void *data, int len)
{
	ws_frame_hdr_t hdr = WEBSOCKET_FRAME_HDR_INIT;
	ws_frame_set_opcode(&hdr, WEBSOCKET_OPCODE_TEXT_FRAME);
	ws_frame_set_fin(&hdr, 1);
	hdr.payload_length_mask = len & 0x7f;
	conn_mod_write(conn, &hdr, sizeof(hdr));
	conn_mod_write(conn, data, len);
}

static void
conn_mod_write_long_frame(conn_t *conn, void *data, int len)
{
	ws_frame_ext_t hdr = WEBSOCKET_FRAME_EXT_INIT;
	ws_frame_set_opcode(&hdr.header, WEBSOCKET_OPCODE_TEXT_FRAME);
	ws_frame_set_fin(&hdr.header, 1);
	hdr.header.payload_length_mask  = 126;
	hdr.payload_length_extended     = htons(len);
	conn_mod_write(conn, &hdr, sizeof(hdr));
	conn_mod_write(conn, data, len);
}

static void
conn_mod_write_frame(conn_t *conn, void *data, int len)
{
	if(conn_is_dead(conn))
		return;

	if(len < WEBSOCKET_MAX_UNEXTENDED_PAYLOAD_DATA_LENGTH)
		conn_mod_write_short_frame(conn, data, len);
	else
		conn_mod_write_long_frame(conn, data, len);
}

/*
 * conn_mod_write_close_frame - send a RFC 6455 CLOSE control frame.
 *
 * Payload is a 2-byte big-endian status code followed by an optional
 * UTF-8 reason string (max 123 bytes so the total payload stays ≤ 125).
 * Sets FLAG_SENT_CLOSE so callers can avoid double-sending.
 */
static void
conn_mod_write_close_frame(conn_t *conn, uint16_t code, const char *reason)
{
	ws_frame_hdr_t hdr = WEBSOCKET_FRAME_HDR_INIT;
	uint16_t wire_code = htons(code);
	size_t reasonlen = reason ? strlen(reason) : 0;

	if(reasonlen > 123)
		reasonlen = 123;

	ws_frame_set_opcode(&hdr, WEBSOCKET_OPCODE_CLOSE_FRAME);
	ws_frame_set_fin(&hdr, 1);
	hdr.payload_length_mask = (uint8_t)(2 + reasonlen);

	conn_mod_write(conn, &hdr, sizeof(hdr));
	conn_mod_write(conn, &wire_code, 2);
	if(reasonlen)
		conn_mod_write(conn, (void *)reason, reasonlen);

	conn_set_sent_close(conn);
}

/* -------------------------------------------------------------------------
 * Data path: plain (IRC) side — write
 * ------------------------------------------------------------------------- */

static void
conn_plain_write_sendq(op_fde_t *fd, void *data)
{
	conn_t *conn = data;
	int retlen;

	if(conn_is_dead(conn))
		return;

	while((retlen = op_linebuf_flush(fd, &conn->plainbuf_out)) > 0)
		conn->plain_out += retlen;

	if(retlen == 0 || (retlen < 0 && !op_ignore_errno(errno)))
	{
		close_conn(conn, false, NULL);
		return;
	}

	if(op_linebuf_alloclen(&conn->plainbuf_out) > 0)
		op_setselect(conn->plain_fd, OP_SELECT_WRITE, conn_plain_write_sendq, conn);
	else
		op_setselect(conn->plain_fd, OP_SELECT_WRITE, NULL, NULL);
}

/* -------------------------------------------------------------------------
 * WebSocket frame processing
 * ------------------------------------------------------------------------- */

static void
ws_frame_unmask(char *msg, int length, uint8_t maskval[WEBSOCKET_MASK_LENGTH])
{
	for(int i = 0; i < length; i++)
		msg[i] = msg[i] ^ maskval[i % 4];
}

static void
conn_mod_process_frame(conn_t *conn, ws_frame_hdr_t *hdr, int masked)
{
	char    msg[WEBSOCKET_MAX_UNEXTENDED_PAYLOAD_DATA_LENGTH];
	uint8_t maskval[WEBSOCKET_MASK_LENGTH];
	int     dolen;

	if(masked)
	{
		dolen = op_rawbuf_get(conn->modbuf_in, maskval, sizeof(maskval));
		if(!dolen)
		{
			close_conn(conn, true, "websocket error: fault unpacking unmask key");
			return;
		}
	}

	if(hdr->payload_length_mask == 0)
		return;

	dolen = op_rawbuf_get(conn->modbuf_in, msg, hdr->payload_length_mask);
	if(!dolen)
	{
		close_conn(conn, true, "websocket error: fault unpacking message");
		return;
	}

	if(masked)
		ws_frame_unmask(msg, dolen, maskval);

	op_linebuf_parse(&conn->plainbuf_out, msg, dolen, 1);
	op_linebuf_parse(&conn->plainbuf_out, "\r\n", 2, 1);
}

static void
conn_mod_process_large(conn_t *conn, ws_frame_hdr_t *hdr, int masked)
{
	char     msg[READBUF_SIZE];
	uint16_t msglen;
	uint8_t  maskval[WEBSOCKET_MASK_LENGTH];
	int      dolen;

	dolen = op_rawbuf_get(conn->modbuf_in, &msglen, sizeof(msglen));
	if(!dolen)
	{
		close_conn(conn, true, "websocket error: fault unpacking message size");
		return;
	}

	msglen = ntohs(msglen);

	/* A valid IRC message (even with IRCv3 tags) never approaches READBUF_SIZE.
	 * Reject oversized frames early rather than risking buffer overflow. */
	if(msglen >= READBUF_SIZE)
	{
		close_conn(conn, true, "websocket error: extended-payload frame too large (%u bytes)", msglen);
		return;
	}

	if(masked)
	{
		dolen = op_rawbuf_get(conn->modbuf_in, maskval, sizeof(maskval));
		if(!dolen)
		{
			close_conn(conn, true, "websocket error: fault unpacking unmask key");
			return;
		}
	}

	dolen = op_rawbuf_get(conn->modbuf_in, msg, msglen);
	if(!dolen)
	{
		close_conn(conn, true, "websocket error: fault unpacking message");
		return;
	}

	if(masked)
		ws_frame_unmask(msg, dolen, maskval);

	op_linebuf_parse(&conn->plainbuf_out, msg, dolen, 1);
	op_linebuf_parse(&conn->plainbuf_out, "\r\n", 2, 1);
}

static void
conn_mod_process_huge(conn_t *conn, ws_frame_hdr_t *hdr, int masked)
{
	uint8_t  lenbuf[8];
	uint64_t msglen;
	int      dolen;

	/* Read the 8-byte extended length to keep the buffer in sync */
	dolen = op_rawbuf_get(conn->modbuf_in, lenbuf, sizeof(lenbuf));
	if(!dolen)
	{
		close_conn(conn, true, "websocket error: fault unpacking huge message size");
		return;
	}

	/* Network (big-endian) to host order, portable */
	msglen = ((uint64_t)lenbuf[0] << 56) | ((uint64_t)lenbuf[1] << 48) |
	         ((uint64_t)lenbuf[2] << 40) | ((uint64_t)lenbuf[3] << 32) |
	         ((uint64_t)lenbuf[4] << 24) | ((uint64_t)lenbuf[5] << 16) |
	         ((uint64_t)lenbuf[6] <<  8) |  (uint64_t)lenbuf[7];

	/*
	 * No valid IRC message (even with IRCv3 tags) approaches 65535 bytes,
	 * let alone 2^63.  Reject with RFC 6455 close code 1009 (message too
	 * big) rather than trying to buffer gigabytes.
	 */
	if(!conn_is_sent_close(conn))
		conn_mod_write_close_frame(conn, WS_CLOSE_TOO_LARGE, "message too large");
	conn_mod_write_sendq(conn->mod_fd, conn);
	close_conn(conn, true, "websocket error: message too large (%" PRIu64 " bytes)", msglen);
}

static void
conn_mod_process_ping(conn_t *conn, ws_frame_hdr_t *hdr, int masked)
{
	char    msg[WEBSOCKET_MAX_UNEXTENDED_PAYLOAD_DATA_LENGTH];
	uint8_t maskval[WEBSOCKET_MASK_LENGTH];
	int     dolen;

	if(masked)
	{
		dolen = op_rawbuf_get(conn->modbuf_in, maskval, sizeof(maskval));
		if(!dolen)
		{
			close_conn(conn, true, "websocket error: fault unpacking unmask key");
			return;
		}
	}

	dolen = 0;
	if(hdr->payload_length_mask > 0)
	{
		dolen = op_rawbuf_get(conn->modbuf_in, msg, hdr->payload_length_mask);
		if(!dolen)
		{
			close_conn(conn, true, "websocket error: fault unpacking message");
			return;
		}
		if(masked)
			ws_frame_unmask(msg, dolen, maskval);
	}

	ws_frame_hdr_t out_hdr = WEBSOCKET_FRAME_HDR_INIT;
	ws_frame_set_opcode(&out_hdr, WEBSOCKET_OPCODE_PONG_FRAME);
	ws_frame_set_fin(&out_hdr, 1);
	out_hdr.payload_length_mask = dolen & 0x7f;

	conn_mod_write(conn, &out_hdr, sizeof(out_hdr));
	conn_mod_write(conn, msg, dolen);
}

static void
conn_mod_process_pong(conn_t *conn, ws_frame_hdr_t *hdr, int masked)
{
	char    msg[WEBSOCKET_MAX_UNEXTENDED_PAYLOAD_DATA_LENGTH];
	uint8_t maskval[WEBSOCKET_MASK_LENGTH];
	int     dolen;

	/* Masking key must be consumed before the payload */
	if(masked)
	{
		dolen = op_rawbuf_get(conn->modbuf_in, maskval, sizeof(maskval));
		if(!dolen)
		{
			close_conn(conn, true, "websocket error: fault unpacking pong unmask key");
			return;
		}
	}

	/* PONG payload may be zero-length; just consume and discard it */
	if(hdr->payload_length_mask > 0)
	{
		dolen = op_rawbuf_get(conn->modbuf_in, msg, hdr->payload_length_mask);
		if(!dolen)
		{
			close_conn(conn, true, "websocket error: fault unpacking pong payload");
			return;
		}
	}
}

static void
conn_mod_process(conn_t *conn)
{
	ws_frame_hdr_t hdr;

	while(1)
	{
		int dolen = op_rawbuf_get(conn->modbuf_in, &hdr, sizeof(hdr));
		if(dolen != sizeof(hdr))
			break;

		int masked = (hdr.payload_length_mask >> 7) == 1;
		hdr.payload_length_mask &= 0x7f;

		int opcode = hdr.opcode_rsv_fin & 0xF;

		/*
		 * RFC 6455 §5.2: RSV1-RSV3 MUST be 0 unless an extension
		 * is negotiated that defines their meaning.  We negotiate no
		 * extensions, so any non-zero RSV is a protocol error.
		 */
		int rsv = (hdr.opcode_rsv_fin >> 4) & 0x7;
		if(rsv != 0)
		{
			if(!conn_is_sent_close(conn))
				conn_mod_write_close_frame(conn, WS_CLOSE_PROTOCOL_ERROR, "nonzero RSV bits");
			conn_mod_write_sendq(conn->mod_fd, conn);
			close_conn(conn, true, "websocket error: nonzero RSV bits (0x%x)", rsv);
			return;
		}

		switch(opcode)
		{
		case WEBSOCKET_OPCODE_CLOSE_FRAME:
			/*
			 * RFC 6455 §5.5.1: if we haven't already sent a CLOSE,
			 * echo one back before tearing down the connection.
			 */
			if(!conn_is_sent_close(conn))
				conn_mod_write_close_frame(conn, WS_CLOSE_NORMAL, NULL);
			conn_mod_write_sendq(conn->mod_fd, conn);
			close_conn(conn, true, "websocket error: received close frame");
			return;
		case WEBSOCKET_OPCODE_PING_FRAME:
			conn_mod_process_ping(conn, &hdr, masked);
			break;
		case WEBSOCKET_OPCODE_PONG_FRAME:
			conn_mod_process_pong(conn, &hdr, masked);
			break;
		default:
			switch(hdr.payload_length_mask)
			{
			case 126:
				conn_mod_process_large(conn, &hdr, masked);
				break;
			case 127:
				conn_mod_process_huge(conn, &hdr, masked);
				break;
			default:
				conn_mod_process_frame(conn, &hdr, masked);
				break;
			}
		}

		if(conn_is_dead(conn))
			return;
	}

	/* Flush any pending WebSocket output (e.g. PONG responses) */
	conn_mod_write_sendq(conn->mod_fd, conn);
	conn_plain_write_sendq(conn->plain_fd, conn);
}

/* -------------------------------------------------------------------------
 * WebSocket upgrade handshake (RFC 6455)
 *
 * Accumulates raw bytes from modbuf_in into a dedicated heap buffer
 * (conn->hs_buf) across multiple calls, so a handshake split across
 * several TCP segments is handled correctly.
 *
 * Once the full HTTP header block (\r\n\r\n) has arrived we validate:
 *   - Upgrade: websocket          (required, case-insensitive)
 *   - Connection: ... Upgrade ... (required, token list, case-insensitive)
 *   - Sec-WebSocket-Version: 13   (required)
 *   - Sec-WebSocket-Key: <key>    (required)
 *   - Sec-WebSocket-Protocol: ... (optional; we echo "irc" if present)
 *
 * Any bytes that arrived after the HTTP headers (i.e. the first WebSocket
 * frame data piggybacked on the same segment) are re-queued into modbuf_in
 * and processed immediately as frames.
 *
 * On any validation failure we send HTTP 400 and close the connection.
 * ------------------------------------------------------------------------- */
static void
conn_mod_handshake_process(conn_t *conn)
{
	char  chunk[READBUF_SIZE];
	char *hdr_end;
	int   dolen;

	/* Allocate the accumulation buffer on first call */
	if(conn->hs_buf == NULL)
	{
		conn->hs_buf = op_malloc(WS_MAX_HEADER_SIZE + 1);
		conn->hs_len = 0;
	}

	/* Drain modbuf_in into hs_buf until we see \r\n\r\n or hit the cap */
	while((dolen = op_rawbuf_get(conn->modbuf_in, chunk, sizeof(chunk))) > 0)
	{
		if(conn->hs_len + (size_t)dolen > WS_MAX_HEADER_SIZE)
		{
			static const char toobig[] =
				"HTTP/1.1 400 Bad Request\r\n"
				"Content-Length: 0\r\n\r\n";
			conn_mod_write(conn, toobig, strlen(toobig));
			conn_mod_write_sendq(conn->mod_fd, conn);
			close_conn(conn, false, "websocket error: handshake too large");
			return;
		}
		memcpy(conn->hs_buf + conn->hs_len, chunk, dolen);
		conn->hs_len += dolen;
		conn->hs_buf[conn->hs_len] = '\0';
	}

	/* Wait for the complete header block */
	hdr_end = strstr(conn->hs_buf, "\r\n\r\n");
	if(!hdr_end)
		return;

	/*
	 * Re-queue any frame data that arrived in the same segment as the
	 * HTTP headers (unusual but valid).
	 */
	{
		char  *frame_start = hdr_end + 4;
		size_t frame_len   = (conn->hs_buf + conn->hs_len) - frame_start;
		if(frame_len > 0)
			op_rawbuf_append(conn->modbuf_in, frame_start, frame_len);
	}

	/* --- Parse headers -------------------------------------------------- */
	char client_key[64]  = "";
	char ws_subproto[64] = "";
	int  have_upgrade    = 0;
	int  have_connection = 0;
	int  have_version    = 0;

	/* skip the request line */
	char *line = strchr(conn->hs_buf, '\n');
	if(line)
		line++;

	while(line != NULL && line < hdr_end)
	{
		char *eol = memchr(line, '\n', hdr_end + 2 - line);
		if(!eol)
			break;

		size_t linelen = (size_t)(eol - line);
		char hline[512];
		if(linelen >= sizeof(hline))
		{
			line = eol + 1;
			continue;
		}
		memcpy(hline, line, linelen);
		hline[linelen] = '\0';
		if(linelen > 0 && hline[linelen - 1] == '\r')
			hline[--linelen] = '\0';

		char *colon = strchr(hline, ':');
		if(colon != NULL)
		{
			*colon = '\0';
			char *name  = hline;
			char *value = colon + 1;
			while(*value == ' ' || *value == '\t')
				value++;

			if(op_strcasecmp(name, "Upgrade") == 0)
				have_upgrade = (op_strcasecmp(value, "websocket") == 0);
			else if(op_strcasecmp(name, "Connection") == 0)
				have_connection = (op_strcasestr(value, "Upgrade") != NULL);
			else if(op_strcasecmp(name, "Sec-WebSocket-Version") == 0)
				have_version = (atoi(value) == 13);
			else if(op_strcasecmp(name, "Sec-WebSocket-Key") == 0)
				op_strlcpy(client_key, value, sizeof(client_key));
			else if(op_strcasecmp(name, "Sec-WebSocket-Protocol") == 0)
				op_strlcpy(ws_subproto, value, sizeof(ws_subproto));
		}

		line = eol + 1;
	}

	/* Free the accumulation buffer — we no longer need it */
	op_free(conn->hs_buf);
	conn->hs_buf = NULL;
	conn->hs_len = 0;

	/* --- Validate -------------------------------------------------------- */
	if(!have_upgrade || !have_connection || !have_version || !client_key[0])
	{
		static const char badreq[] =
			"HTTP/1.1 400 Bad Request\r\n"
			"Sec-WebSocket-Version: 13\r\n"
			"Content-Length: 0\r\n\r\n";
		conn_mod_write(conn, badreq, strlen(badreq));
		conn_mod_write_sendq(conn->mod_fd, conn);
		close_conn(conn, false, "websocket error: invalid upgrade request");
		return;
	}

	/* --- Compute Sec-WebSocket-Accept ------------------------------------ */
	{
		SHA1    sha1;
		uint8_t digest[SHA1_DIGEST_LENGTH];

		sha1_init(&sha1);
		sha1_update(&sha1, (uint8_t *)client_key, strlen(client_key));
		sha1_update(&sha1, (uint8_t *)WEBSOCKET_SERVER_KEY,
		            strlen(WEBSOCKET_SERVER_KEY));
		sha1_final(&sha1, digest);

		char *accept = (char *)op_base64_encode(digest, SHA1_DIGEST_LENGTH);

		conn_set_keyed(conn);

		conn_mod_write(conn, WEBSOCKET_ANSWER_STRING_1,
		               strlen(WEBSOCKET_ANSWER_STRING_1));
		conn_mod_write(conn, accept, strlen(accept));
		op_free(accept);
	}

	/* Echo the IRC subprotocol if the client requested it */
	if(ws_subproto[0] && op_strcasestr(ws_subproto, "irc") != NULL)
	{
		static const char proto_hdr[] = "\r\nSec-WebSocket-Protocol: irc";
		conn_mod_write(conn, proto_hdr, strlen(proto_hdr));
	}

	conn_mod_write(conn, WEBSOCKET_ANSWER_STRING_2, strlen(WEBSOCKET_ANSWER_STRING_2));
	conn_mod_write_sendq(conn->mod_fd, conn);

	/* Process any frame data that was piggybacked with the HTTP headers */
	conn_mod_process(conn);
}

/* -------------------------------------------------------------------------
 * Data path: WebSocket (mod) side — read
 * ------------------------------------------------------------------------- */

static void
conn_mod_read_cb(op_fde_t *fd, void *data)
{
	char    inbuf[READBUF_SIZE];
	conn_t *conn = data;
	int     length;

	if(conn == NULL)
		return;

	if(conn_is_dead(conn))
		return;

	while(1)
	{
		if(conn_is_dead(conn))
			return;

		length = op_read(fd, inbuf, sizeof(inbuf));

		if(length < 0)
		{
			if(op_ignore_errno(errno))
			{
				op_setselect(fd, OP_SELECT_READ, conn_mod_read_cb, conn);
				conn_plain_write_sendq(conn->plain_fd, conn);
			}
			else
				close_conn(conn, false, "Connection closed");
			return;
		}
		else if(length == 0)
		{
			close_conn(conn, false, "Connection closed");
			return;
		}

		op_rawbuf_append(conn->modbuf_in, inbuf, length);
		if(!conn_is_keyed(conn))
			conn_mod_handshake_process(conn);
		else
			conn_mod_process(conn);

		if((size_t)length < sizeof(inbuf))
		{
			op_setselect(fd, OP_SELECT_READ, conn_mod_read_cb, conn);
			return;
		}
	}
}

/* -------------------------------------------------------------------------
 * Data path: plain (IRC) side — read
 * ------------------------------------------------------------------------- */

static bool
plain_check_cork(conn_t *conn)
{
	if(op_rawbuf_length(conn->modbuf_out) >= CORK_THRESHOLD)
	{
		/* if we have over CORK_THRESHOLD pending outbound, don't read until
		 * we've cleared the queue */
		conn_set_cork(conn);
		op_setselect(conn->plain_fd, OP_SELECT_READ, NULL, NULL);
		if(conn_is_keyed(conn))
			conn_mod_write_sendq(conn->mod_fd, conn);
		return true;
	}
	return false;
}

static void
conn_plain_process_recvq(conn_t *conn)
{
	char inbuf[READBUF_SIZE];

	while(1)
	{
		int dolen = op_linebuf_get(&conn->plainbuf_in, inbuf, sizeof inbuf,
		                           LINEBUF_COMPLETE, LINEBUF_PARSED);
		if(!dolen)
			break;
		conn_mod_write_frame(conn, inbuf, dolen);
	}

	if(conn_is_keyed(conn))
		conn_mod_write_sendq(conn->mod_fd, conn);
}

static void
conn_plain_read_cb(op_fde_t *fd, void *data)
{
	char    inbuf[READBUF_SIZE];
	conn_t *conn = data;
	int     length;

	if(conn == NULL)
		return;

	if(conn_is_dead(conn))
		return;

	if(plain_check_cork(conn))
		return;

	while(1)
	{
		if(conn_is_dead(conn))
			return;

		length = op_read(conn->plain_fd, inbuf, sizeof(inbuf));

		if(length == 0 || (length < 0 && !op_ignore_errno(errno)))
		{
			close_conn(conn, false, NULL);
			return;
		}

		if(length < 0)
		{
			op_setselect(conn->plain_fd, OP_SELECT_READ, conn_plain_read_cb, conn);
			if(conn_is_keyed(conn))
				conn_plain_process_recvq(conn);
			return;
		}

		conn->plain_in += length;
		(void)op_linebuf_parse(&conn->plainbuf_in, inbuf, length, 0);

		if(conn_is_dead(conn))
			return;
		if(plain_check_cork(conn))
			return;
	}
}

static void
conn_plain_read_shutdown_cb(op_fde_t *fd, void *data)
{
	char    inbuf[READBUF_SIZE];
	conn_t *conn = data;
	int     length;

	if(conn == NULL)
		return;

	while(1)
	{
		length = op_read(conn->plain_fd, inbuf, sizeof(inbuf));

		if(length == 0 || (length < 0 && !op_ignore_errno(errno)))
		{
			op_close(conn->plain_fd);
			op_dlinkAdd(conn, &conn->node, &dead_list);
			return;
		}

		if(length < 0)
		{
			op_setselect(conn->plain_fd, OP_SELECT_READ,
			             conn_plain_read_shutdown_cb, conn);
			return;
		}
	}
}

/* -------------------------------------------------------------------------
 * IPC command dispatch
 * ------------------------------------------------------------------------- */

static void
wsock_process(mod_ctl_t *ctl, mod_ctl_buf_t *ctlb)
{
	conn_t *conn = make_conn(ctl, ctlb->F[0], ctlb->F[1]);

	uint32_t id = unpack_uint32(&ctlb->buf[1]);
	conn_add_id_hash(conn, id);
	conn_set_ws(conn);

	if(op_get_type(conn->mod_fd) == OP_FD_UNKNOWN)
		op_set_type(conn->mod_fd, OP_FD_SOCKET);
	if(op_get_type(conn->plain_fd) == OP_FD_UNKNOWN)
		op_set_type(conn->plain_fd, OP_FD_SOCKET);

	conn_mod_read_cb(conn->mod_fd, conn);
	conn_plain_read_cb(conn->plain_fd, conn);
}

static void
mod_process_cmd_recv(mod_ctl_t *ctl)
{
	op_dlink_node *ptr, *next;

	OP_DLINK_FOREACH_SAFE(ptr, next, ctl->readq.head)
	{
		mod_ctl_buf_t *ctl_buf = ptr->data;

		if(ctl_buf->buflen < 1)
		{
			fprintf(stderr, "wsockd: mod_process_cmd_recv: zero-length message, ignoring\n");
			op_dlinkDelete(ptr, &ctl->readq);
			op_free(ctl_buf->buf);
			op_free(ctl_buf);
			continue;
		}

		switch(*ctl_buf->buf)
		{
		case 'A':
			if(ctl_buf->nfds != 2 || ctl_buf->buflen != 5)
				cleanup_bad_message(ctl, ctl_buf);
			else
				wsock_process(ctl, ctl_buf);
			break;
		default:
			fprintf(stderr, "wsockd: unknown IPC command '%c' (0x%02x)\n",
			        *ctl_buf->buf, (unsigned char)*ctl_buf->buf);
			break;
		}

		op_dlinkDelete(ptr, &ctl->readq);
		op_free(ctl_buf->buf);
		op_free(ctl_buf);
	}
}

static void
mod_read_ctl(op_fde_t *F, void *data)
{
	mod_ctl_t *ctl = data;
	int retlen;

	do
	{
		mod_ctl_buf_t *ctl_buf = op_malloc(sizeof(mod_ctl_buf_t));
		ctl_buf->buf    = op_malloc(READBUF_SIZE);
		ctl_buf->buflen = READBUF_SIZE;
		retlen = op_recv_fd_buf(ctl->F, ctl_buf->buf, ctl_buf->buflen,
		                        ctl_buf->F, MAXPASSFD);
		if(retlen <= 0)
		{
			op_free(ctl_buf->buf);
			op_free(ctl_buf);
		}
		else
		{
			int i;
			ctl_buf->buflen = retlen;
			op_dlinkAddTail(ctl_buf, &ctl_buf->node, &ctl->readq);
			for(i = 0; i < MAXPASSFD && ctl_buf->F[i] != NULL; i++)
				;
			ctl_buf->nfds = i;
		}
	}
	while(retlen > 0);

	if(retlen == 0 || (retlen < 0 && !op_ignore_errno(errno)))
		exit(0);

	mod_process_cmd_recv(ctl);
	op_setselect(ctl->F, OP_SELECT_READ, mod_read_ctl, ctl);
}

static void
read_pipe_ctl(op_fde_t *F, void *data)
{
	char inbuf[READBUF_SIZE];
	int  retlen;

	while((retlen = op_read(F, inbuf, sizeof(inbuf))) > 0)
		;  /* we don't do anything with the pipe; just care if the other process dies */

	if(retlen == 0 || (retlen < 0 && !op_ignore_errno(errno)))
		exit(0);

	op_setselect(F, OP_SELECT_READ, read_pipe_ctl, NULL);
}

/* -------------------------------------------------------------------------
 * Entry point
 * ------------------------------------------------------------------------- */

int
main(int argc, char **argv)
{
	const char *s_ctlfd = getenv("CTL_FD");
	const char *s_pipe  = getenv("CTL_PIPE");
	const char *s_pid   = getenv("CTL_PPID");

	if(s_ctlfd == NULL || s_pipe == NULL || s_pid == NULL)
	{
		fprintf(stderr, "This is the ophion wsockd for internal ircd use.\n");
		fprintf(stderr, "You aren't supposed to run me directly. Exiting.\n");
		exit(1);
	}

	int ctlfd  = atoi(s_ctlfd);
	int pipefd = atoi(s_pipe);
	ppid       = atoi(s_pid);

	int maxfd = maxconn();

#ifndef _WIN32
	for(int x = 0; x < maxfd; x++)
	{
		if(x != ctlfd && x != pipefd && x > 2)
			close(x);
	}

	int x = open("/dev/null", O_RDWR);
	if(x >= 0)
	{
		if(ctlfd != 0 && pipefd != 0)
			dup2(x, 0);
		if(ctlfd != 1 && pipefd != 1)
			dup2(x, 1);
		if(ctlfd != 2 && pipefd != 2)
			dup2(x, 2);
		if(x > 2)
			close(x);
	}
#endif

	setup_signals();
	op_lib_init(NULL, NULL, NULL, 0, maxfd, 1024, 4096);
	op_linebuf_init(4096);
	op_init_rawbuffers(4096);

	mod_ctl          = op_malloc(sizeof(mod_ctl_t));
	mod_ctl->F       = op_open(ctlfd,  OP_FD_SOCKET, "ircd control socket");
	mod_ctl->F_pipe  = op_open(pipefd, OP_FD_PIPE,   "ircd pipe");
	op_set_nb(mod_ctl->F);
	op_set_nb(mod_ctl->F_pipe);

	op_event_addish("clean_dead_conns", clean_dead_conns, NULL, 10);
	read_pipe_ctl(mod_ctl->F_pipe, NULL);
	mod_read_ctl(mod_ctl->F, mod_ctl);

	op_lib_loop(0);
	return 0;
}
