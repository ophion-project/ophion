/*
 *  ssld.c: Ophion IRC Daemon — TLS helper process
 *  Copyright (C) 2007 Aaron Sethman <androsyn@ratbox.org>
 *  Copyright (C) 2007 ircd-ratbox development team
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

#define MAXPASSFD 4
#ifndef READBUF_SIZE
#define READBUF_SIZE 16384
#endif

/* Outbound ciphertext threshold above which we pause reading from the plain side */
#define CORK_THRESHOLD  4096
/* Max SSL handshakes allowed per PERIODIC_SECS window before flood-close */
#define HANDSHAKE_LIMIT 2
/* Interval (seconds) for the handshake-flood check and dead-conn sweep */
#define PERIODIC_SECS   10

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
	rawbuf_head_t  *plainbuf_out;
	uint32_t        id;
	op_fde_t       *mod_fd;
	op_fde_t       *plain_fd;
	uint64_t        mod_out;
	uint64_t        mod_in;
	uint64_t        plain_in;
	uint64_t        plain_out;
	uint8_t         flags;
} conn_t;

/* Connection flag bits */
#define FLAG_SSL           0x01
#define FLAG_CORK          0x04
#define FLAG_DEAD          0x08
#define FLAG_SSL_W_WANTS_R 0x10  /* TLS write needs to wait for read (renegotiation) */
#define FLAG_SSL_R_WANTS_W 0x20  /* TLS read needs to wait for write (renegotiation) */

/* Typed inline accessors — safer and more debuggable than raw macros */
static inline bool conn_is_ssl(const conn_t *c)        { return c->flags & FLAG_SSL; }
static inline bool conn_is_cork(const conn_t *c)       { return c->flags & FLAG_CORK; }
static inline bool conn_is_dead(const conn_t *c)       { return c->flags & FLAG_DEAD; }
static inline bool conn_ssl_w_wants_r(const conn_t *c) { return c->flags & FLAG_SSL_W_WANTS_R; }
static inline bool conn_ssl_r_wants_w(const conn_t *c) { return c->flags & FLAG_SSL_R_WANTS_W; }

static inline void conn_set_ssl(conn_t *c)           { c->flags |= FLAG_SSL; }
static inline void conn_set_cork(conn_t *c)          { c->flags |= FLAG_CORK; }
static inline void conn_set_dead(conn_t *c)          { c->flags |= FLAG_DEAD; }
static inline void conn_set_ssl_w_wants_r(conn_t *c) { c->flags |= FLAG_SSL_W_WANTS_R; }
static inline void conn_set_ssl_r_wants_w(conn_t *c) { c->flags |= FLAG_SSL_R_WANTS_W; }

static inline void conn_clear_cork(conn_t *c)          { c->flags &= ~FLAG_CORK; }
static inline void conn_clear_ssl_w_wants_r(conn_t *c) { c->flags &= ~FLAG_SSL_W_WANTS_R; }
static inline void conn_clear_ssl_r_wants_w(conn_t *c) { c->flags &= ~FLAG_SSL_R_WANTS_W; }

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
 * Forward declarations and globals
 * ------------------------------------------------------------------------- */
static void conn_mod_read_cb(op_fde_t *fd, void *data);
static void conn_mod_write_sendq(op_fde_t *fd, void *data);
static void conn_plain_write(conn_t *conn, const void *data, size_t len);
static void conn_plain_write_sendq(op_fde_t *fd, void *data);
static void mod_write_ctl(op_fde_t *fd, void *data);
static void mod_process_cmd_recv(mod_ctl_t *ctl);
static void conn_plain_read_cb(op_fde_t *fd, void *data);
static void conn_plain_read_shutdown_cb(op_fde_t *fd, void *data);
static void mod_cmd_write_queue(mod_ctl_t *ctl, const void *data, size_t len);

static const char *remote_closed = "Remote host closed the connection";
static bool ssld_ssl_ok;
static int  certfp_method = OP_SSL_CERTFP_METH_CERT_SHA1;

/* -------------------------------------------------------------------------
 * Connection management
 * ------------------------------------------------------------------------- */

static conn_t *
conn_find_by_id(uint32_t id)
{
	op_dlink_node *ptr;
	OP_DLINK_FOREACH(ptr, connid_hash(id)->head)
	{
		conn_t *conn = ptr->data;
		if(conn->id == id && !conn_is_dead(conn))
			return conn;
	}
	return NULL;
}

static void
conn_add_id_hash(conn_t *conn, uint32_t id)
{
	conn->id = id;
	op_dlinkAdd(conn, &conn->node, connid_hash(id));
}

static void
free_conn(conn_t *conn)
{
	op_free_rawbuffer(conn->modbuf_out);
	op_free_rawbuffer(conn->plainbuf_out);
	op_free(conn);
}

static void
clean_dead_conns(void *unused)
{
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

	op_rawbuf_flush(conn->modbuf_out, conn->mod_fd);
	op_rawbuf_flush(conn->plainbuf_out, conn->plain_fd);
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
	conn->ctl          = ctl;
	conn->modbuf_out   = op_new_rawbuffer();
	conn->plainbuf_out = op_new_rawbuffer();
	conn->mod_fd       = mod_fd;
	conn->plain_fd     = plain_fd;
	conn->id           = (uint32_t)-1;
	op_set_nb(mod_fd);
	op_set_nb(plain_fd);
	return conn;
}

/* -------------------------------------------------------------------------
 * Handshake flood protection
 * ------------------------------------------------------------------------- */

static void
check_handshake_flood(void *unused)
{
	for(int i = 0; i < CONN_HASH_SIZE; i++)
	{
		op_dlink_node *ptr, *next;
		OP_DLINK_FOREACH_SAFE(ptr, next, connid_hash_table[i].head)
		{
			conn_t *conn = ptr->data;
			if(!conn_is_ssl(conn))
				continue;
			if(op_ssl_handshake_count(conn->mod_fd) > HANDSHAKE_LIMIT)
				close_conn(conn, true, "Handshake flooding");
			else
				op_ssl_clear_handshake_count(conn->mod_fd);
		}
	}
}

/* -------------------------------------------------------------------------
 * Data path: encrypted (mod) side
 * ------------------------------------------------------------------------- */

static void
conn_mod_write_sendq(op_fde_t *fd, void *data)
{
	conn_t *conn = data;
	int retlen;

	if(conn_is_dead(conn))
		return;

	if(conn_ssl_w_wants_r(conn))
	{
		conn_clear_ssl_w_wants_r(conn);
		conn_mod_read_cb(conn->mod_fd, conn);
		if(conn_is_dead(conn))
			return;
	}

	while((retlen = op_rawbuf_flush(conn->modbuf_out, fd)) > 0)
		conn->mod_out += retlen;

	if(retlen == 0)
	{
		close_conn(conn, true, "%s", remote_closed);
		return;
	}
	if(retlen < 0 && !op_ignore_errno(errno))
	{
		const char *err = (conn_is_ssl(conn) && retlen == OP_RW_SSL_ERROR)
			? op_get_ssl_strerror(conn->mod_fd)
			: strerror(errno);
		close_conn(conn, true, "Write error: %s", err);
		return;
	}

	if(op_rawbuf_length(conn->modbuf_out) > 0)
	{
		if(retlen != OP_RW_SSL_NEED_READ)
		{
			op_setselect(conn->mod_fd, OP_SELECT_WRITE, conn_mod_write_sendq, conn);
		}
		else
		{
			op_setselect(conn->mod_fd, OP_SELECT_READ,  conn_mod_write_sendq, conn);
			op_setselect(conn->mod_fd, OP_SELECT_WRITE, NULL, NULL);
			conn_set_ssl_w_wants_r(conn);
		}
	}
	else
	{
		op_setselect(conn->mod_fd, OP_SELECT_WRITE, NULL, NULL);
	}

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
conn_mod_read_cb(op_fde_t *fd, void *data)
{
	char inbuf[READBUF_SIZE];
	conn_t *conn = data;

	if(conn == NULL || conn_is_dead(conn))
		return;

	if(conn_ssl_r_wants_w(conn))
	{
		conn_clear_ssl_r_wants_w(conn);
		conn_mod_write_sendq(conn->mod_fd, conn);
		if(conn_is_dead(conn))
			return;
	}

	while(1)
	{
		if(conn_is_dead(conn))
			return;

		int length = op_read(conn->mod_fd, inbuf, sizeof(inbuf));

		if(length == 0)
		{
			close_conn(conn, true, "%s", remote_closed);
			return;
		}
		if(length < 0 && !op_ignore_errno(errno))
		{
			const char *err = (conn_is_ssl(conn) && length == OP_RW_SSL_ERROR)
				? op_get_ssl_strerror(conn->mod_fd)
				: strerror(errno);
			close_conn(conn, true, "Read error: %s", err);
			return;
		}
		if(length < 0)
		{
			if(length != OP_RW_SSL_NEED_WRITE)
			{
				op_setselect(conn->mod_fd, OP_SELECT_READ, conn_mod_read_cb, conn);
			}
			else
			{
				op_setselect(conn->mod_fd, OP_SELECT_READ,  NULL, NULL);
				op_setselect(conn->mod_fd, OP_SELECT_WRITE, conn_mod_read_cb, conn);
				conn_set_ssl_r_wants_w(conn);
			}
			conn_plain_write_sendq(conn->plain_fd, conn);
			return;
		}

		conn->mod_in += length;
		conn_plain_write(conn, inbuf, length);
	}
}

/* -------------------------------------------------------------------------
 * Data path: plain (ircd) side
 * ------------------------------------------------------------------------- */

static void
conn_plain_write(conn_t *conn, const void *data, size_t len)
{
	if(conn_is_dead(conn))
		return;
	op_rawbuf_append(conn->plainbuf_out, (void *)data, len);
}

static void
conn_plain_write_sendq(op_fde_t *fd, void *data)
{
	conn_t *conn = data;
	int retlen;

	if(conn_is_dead(conn))
		return;

	while((retlen = op_rawbuf_flush(conn->plainbuf_out, fd)) > 0)
		conn->plain_out += retlen;

	if(retlen == 0 || (retlen < 0 && !op_ignore_errno(errno)))
	{
		close_conn(conn, false, NULL);
		return;
	}

	if(op_rawbuf_length(conn->plainbuf_out) > 0)
		op_setselect(conn->plain_fd, OP_SELECT_WRITE, conn_plain_write_sendq, conn);
	else
		op_setselect(conn->plain_fd, OP_SELECT_WRITE, NULL, NULL);
}

static bool
plain_check_cork(conn_t *conn)
{
	if(op_rawbuf_length(conn->modbuf_out) < CORK_THRESHOLD)
		return false;

	/* Too much ciphertext pending: pause reading from ircd until the
	 * client drains some of the backlog. */
	conn_set_cork(conn);
	op_setselect(conn->plain_fd, OP_SELECT_READ, NULL, NULL);
	conn_mod_write_sendq(conn->mod_fd, conn);
	return true;
}

static void
conn_plain_read_cb(op_fde_t *fd, void *data)
{
	char inbuf[READBUF_SIZE];
	conn_t *conn = data;

	if(conn == NULL || conn_is_dead(conn))
		return;
	if(plain_check_cork(conn))
		return;

	while(1)
	{
		if(conn_is_dead(conn))
			return;

		int length = op_read(conn->plain_fd, inbuf, sizeof(inbuf));

		if(length == 0 || (length < 0 && !op_ignore_errno(errno)))
		{
			close_conn(conn, false, NULL);
			return;
		}
		if(length < 0)
		{
			op_setselect(conn->plain_fd, OP_SELECT_READ, conn_plain_read_cb, conn);
			conn_mod_write_sendq(conn->mod_fd, conn);
			return;
		}

		conn->plain_in += length;
		conn_mod_write(conn, inbuf, length);
		if(conn_is_dead(conn) || plain_check_cork(conn))
			return;
	}
}

static void
conn_plain_read_shutdown_cb(op_fde_t *fd, void *data)
{
	char inbuf[READBUF_SIZE];
	conn_t *conn = data;

	if(conn == NULL)
		return;

	while(1)
	{
		int length = op_read(conn->plain_fd, inbuf, sizeof(inbuf));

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
 * Control channel: ircd → ssld
 * ------------------------------------------------------------------------- */

/* Maximum byte count accepted for any single outbound control message.
 * The largest legitimate payload is a stats reply (~512 bytes) or a cipher
 * string reply (~512 bytes).  Reject anything larger to prevent a logic bug
 * in a caller from causing a huge allocation or a length/content mismatch
 * on the receiving ircd side. */
#define MOD_CTL_MSG_MAX 1024

static void
mod_cmd_write_queue(mod_ctl_t *ctl, const void *data, size_t len)
{
	if(len == 0 || len > MOD_CTL_MSG_MAX)
	{
		fprintf(stderr, "ssld: mod_cmd_write_queue: rejecting control message with invalid length %zu\n", len);
		return;
	}
	mod_ctl_buf_t *ctl_buf = op_malloc(sizeof(mod_ctl_buf_t));
	ctl_buf->buf    = op_malloc(len);
	ctl_buf->buflen = len;
	ctl_buf->nfds   = 0;
	memcpy(ctl_buf->buf, data, len);
	op_dlinkAddTail(ctl_buf, &ctl_buf->node, &ctl->writeq);
	mod_write_ctl(ctl->F, ctl);
}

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
			ctl_buf->buflen = retlen;
			op_dlinkAddTail(ctl_buf, &ctl_buf->node, &ctl->readq);
			int i;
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
	int retlen;

	/* Drain the pipe — we only care whether the parent process is alive */
	while((retlen = op_read(F, inbuf, sizeof(inbuf))) > 0)
		;

	if(retlen == 0 || (retlen < 0 && !op_ignore_errno(errno)))
		exit(0);

	op_setselect(F, OP_SELECT_READ, read_pipe_ctl, NULL);
}

/* -------------------------------------------------------------------------
 * System resource helpers
 * ------------------------------------------------------------------------- */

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
 * TLS handshake notifications to ircd
 * ------------------------------------------------------------------------- */

static void
ssl_send_cipher(conn_t *conn)
{
	if(!conn_is_ssl(conn))
		return;

	const char *p = op_ssl_get_cipher(conn->mod_fd);
	if(p == NULL)
		return;

	uint8_t buf[512];
	buf[0] = 'C';
	pack_uint32(&buf[1], conn->id);
	op_strlcpy((char *)&buf[5], p, sizeof(buf) - 5);
	mod_cmd_write_queue(conn->ctl, buf, strlen((char *)&buf[5]) + 1 + 5);
}

static void
ssl_send_certfp(conn_t *conn)
{
	/* Send one 'F' message per supported fingerprint method so the ircd
	 * can store all of them and serve whichever the admin configures. */
	static const int all_methods[] = {
		OP_SSL_CERTFP_METH_CERT_SHA1,
		OP_SSL_CERTFP_METH_CERT_SHA256,
		OP_SSL_CERTFP_METH_CERT_SHA512,
		OP_SSL_CERTFP_METH_SPKI_SHA256,
		OP_SSL_CERTFP_METH_SPKI_SHA512,
	};

	for (size_t i = 0; i < sizeof(all_methods) / sizeof(all_methods[0]); i++)
	{
		uint8_t buf[OP_SSL_CERTFP_HDR_LEN + OP_SSL_CERTFP_LEN];
		int len = op_get_ssl_certfp(conn->mod_fd, &buf[OP_SSL_CERTFP_HDR_LEN], all_methods[i]);
		if (!len)
			continue;

		/* Guard against a buggy or unexpected certfp backend returning
		 * more bytes than the buffer can hold.  Abort the per-method
		 * send rather than crashing the helper with a fatal assert. */
		if(len > OP_SSL_CERTFP_LEN)
		{
			fprintf(stderr, "ssld: ssl_send_certfp: certfp method %d returned oversized length %d (max %d), skipping\n",
			        all_methods[i], len, OP_SSL_CERTFP_LEN);
			continue;
		}
		buf[0] = 'F';
		pack_uint32(&buf[1], conn->id);
		pack_uint32(&buf[5], all_methods[i]);
		pack_uint32(&buf[9], len);
		mod_cmd_write_queue(conn->ctl, buf, OP_SSL_CERTFP_HDR_LEN + len);
	}
}

static void
ssl_send_open(conn_t *conn)
{
	uint8_t buf[5];
	buf[0] = 'O';
	pack_uint32(&buf[1], conn->id);
	mod_cmd_write_queue(conn->ctl, buf, 5);
}

/* -------------------------------------------------------------------------
 * TLS handshake callbacks
 * ------------------------------------------------------------------------- */

static void
ssl_process_accept_cb(op_fde_t *F, int status, struct sockaddr *addr,
		      op_socklen_t len, void *data)
{
	conn_t *conn = data;

	if(status == OP_OK)
	{
		ssl_send_cipher(conn);
		ssl_send_certfp(conn);
		ssl_send_open(conn);
		conn_mod_read_cb(conn->mod_fd, conn);
		conn_plain_read_cb(conn->plain_fd, conn);
		return;
	}
	/* ircd doesn't care about the reason for failed handshakes */
	close_conn(conn, false, NULL);
}

static void
ssl_process_connect_cb(op_fde_t *F, int status, void *data)
{
	conn_t *conn = data;

	if(status == OP_OK)
	{
		ssl_send_cipher(conn);
		ssl_send_certfp(conn);
		ssl_send_open(conn);
		conn_mod_read_cb(conn->mod_fd, conn);
		conn_plain_read_cb(conn->plain_fd, conn);
	}
	else if(status == OP_ERR_TIMEOUT)
	{
		close_conn(conn, true, "TLS handshake timed out");
	}
	else if(status == OP_ERROR_SSL)
	{
		close_conn(conn, true, "%s", op_get_ssl_strerror(conn->mod_fd));
	}
	else
	{
		close_conn(conn, true, "TLS handshake failed");
	}
}

/* -------------------------------------------------------------------------
 * IPC command handlers
 * ------------------------------------------------------------------------- */

static void
cleanup_bad_message(const mod_ctl_t *ctl, mod_ctl_buf_t *ctlb)
{
	fprintf(stderr, "ssld: dropping malformed control message (cmd='%c' nfds=%d buflen=%zu)\n",
		(char)*ctlb->buf, ctlb->nfds, ctlb->buflen);
	for(int i = 0; i < ctlb->nfds; i++)
		op_close(ctlb->F[i]);
}

static void
ssl_process_accept(mod_ctl_t *ctl, mod_ctl_buf_t *ctlb)
{
	conn_t *conn = make_conn(ctl, ctlb->F[0], ctlb->F[1]);
	uint32_t id  = unpack_uint32(&ctlb->buf[1]);
	conn_add_id_hash(conn, id);
	conn_set_ssl(conn);

	if(op_get_type(conn->mod_fd) & OP_FD_UNKNOWN)
		op_set_type(conn->mod_fd, OP_FD_SOCKET);
	if(op_get_type(conn->plain_fd) == OP_FD_UNKNOWN)
		op_set_type(conn->plain_fd, OP_FD_SOCKET);

	op_ssl_start_accepted(ctlb->F[0], ssl_process_accept_cb, conn, 10);
}

static void
ssl_change_certfp_method(const mod_ctl_t *ctl, const mod_ctl_buf_t *ctlb)
{
	(void)ctl;
	certfp_method = unpack_uint32(&ctlb->buf[1]);
}

static void
ssl_process_connect(mod_ctl_t *ctl, mod_ctl_buf_t *ctlb)
{
	conn_t *conn = make_conn(ctl, ctlb->F[0], ctlb->F[1]);
	uint32_t id  = unpack_uint32(&ctlb->buf[1]);
	conn_add_id_hash(conn, id);
	conn_set_ssl(conn);

	if(op_get_type(conn->mod_fd) == OP_FD_UNKNOWN)
		op_set_type(conn->mod_fd, OP_FD_SOCKET);
	if(op_get_type(conn->plain_fd) == OP_FD_UNKNOWN)
		op_set_type(conn->plain_fd, OP_FD_SOCKET);

	op_ssl_start_connected(ctlb->F[0], ssl_process_connect_cb, conn, 10);
}

static void
process_stats(mod_ctl_t *ctl, const mod_ctl_buf_t *ctlb)
{
	uint32_t id        = unpack_uint32(&ctlb->buf[1]);
	const uint8_t *key = &ctlb->buf[5];
	conn_t *conn       = conn_find_by_id(id);

	if(conn == NULL)
		return;

	char outstat[512];
	snprintf(outstat, sizeof(outstat), "S %s %llu %llu %llu %llu", key,
		(unsigned long long)conn->plain_out,
		(unsigned long long)conn->mod_in,
		(unsigned long long)conn->plain_in,
		(unsigned long long)conn->mod_out);
	conn->plain_out = conn->plain_in = conn->mod_in = conn->mod_out = 0;
	mod_cmd_write_queue(ctl, outstat, strlen(outstat) + 1);
}

static void
ssl_new_keys(mod_ctl_t *ctl, mod_ctl_buf_t *ctl_buf)
{
	/* Layout: 'K' <reserved> cert\0 key\0 dhparam\0 cipherlist\0 verify_char [hostname\0]
	 * The hostname field is optional — old ircd code omits it (default cert).
	 * When present and non-empty, the cert is registered as an SNI entry. */

	const char *const buf_end = (const char *)ctl_buf->buf + ctl_buf->buflen;
	char *buf = (char *)&ctl_buf->buf[2];

	/* Safely advance past each NUL-terminated field, bailing if the message
	 * is truncated (no NUL found before buf_end). */
#define NEXT_FIELD(dst) \
	do { \
		(dst) = buf; \
		void *_nul = memchr(buf, '\0', (size_t)(buf_end - buf)); \
		if(_nul == NULL) { fprintf(stderr, "ssld: ssl_new_keys: truncated K message\n"); return; } \
		buf = (char *)_nul + 1; \
	} while(0)

	char *cert, *key, *dhparam, *cipher_list;
	NEXT_FIELD(cert);
	NEXT_FIELD(key);
	NEXT_FIELD(dhparam);
	NEXT_FIELD(cipher_list);
#undef NEXT_FIELD

	if(buf >= buf_end)
	{
		fprintf(stderr, "ssld: ssl_new_keys: K message missing verify byte\n");
		return;
	}
	bool  verify     = (*buf == '1');
	buf++;

	/* Optional hostname for SNI: present only when ircd appends it. */
	const char *hostname = (buf < buf_end && *buf) ? buf : NULL;

	if(!*key)         key         = cert;
	if(!*dhparam)     dhparam     = NULL;
	if(!*cipher_list) cipher_list = NULL;

	int ok;
	if(hostname != NULL)
		ok = op_setup_ssl_server_sni(hostname, cert, key, dhparam, cipher_list, verify);
	else
		ok = op_setup_ssl_server(cert, key, dhparam, cipher_list, verify);

	if(!ok)
	{
		static const char invalid = 'I';
		mod_cmd_write_queue(ctl, &invalid, 1);
	}
}

static void
send_nossl_support(mod_ctl_t *ctl, mod_ctl_buf_t *ctlb)
{
	if(ctlb != NULL)
	{
		conn_t *conn = make_conn(ctl, ctlb->F[0], ctlb->F[1]);
		conn_add_id_hash(conn, unpack_uint32(&ctlb->buf[1]));
		close_conn(conn, true, "No SSL/TLS support available");
	}
	static const char nossl_cmd = 'N';
	mod_cmd_write_queue(ctl, &nossl_cmd, 1);
}

static void
send_no_support(mod_ctl_t *ctl)
{
	static const char useless = 'U';
	mod_cmd_write_queue(ctl, &useless, 1);
}

static void
send_version(mod_ctl_t *ctl)
{
	char version[256] = { 'V', 0 };
	op_strlcpy(&version[1], op_lib_version(), sizeof(version) - 1);
	mod_cmd_write_queue(ctl, version, strlen(version));
}

static void
send_nozlib_support(mod_ctl_t *ctl, mod_ctl_buf_t *ctlb)
{
	if(ctlb != NULL)
	{
		conn_t *conn = make_conn(ctl, ctlb->F[0], ctlb->F[1]);
		conn_add_id_hash(conn, unpack_uint32(&ctlb->buf[1]));
		close_conn(conn, true, "No zlib support available");
	}
	static const char nozlib_cmd = 'z';
	mod_cmd_write_queue(ctl, &nozlib_cmd, 1);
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
			fprintf(stderr, "ssld: mod_process_cmd_recv: zero-length message, ignoring\n");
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
			else if(!ssld_ssl_ok)
				send_nossl_support(ctl, ctl_buf);
			else
				ssl_process_accept(ctl, ctl_buf);
			break;

		case 'C':
			if(ctl_buf->buflen != 5)
				cleanup_bad_message(ctl, ctl_buf);
			else if(!ssld_ssl_ok)
				send_nossl_support(ctl, ctl_buf);
			else
				ssl_process_connect(ctl, ctl_buf);
			break;

		case 'F':
			if(ctl_buf->buflen != 5)
				cleanup_bad_message(ctl, ctl_buf);
			else
				ssl_change_certfp_method(ctl, ctl_buf);
			break;

		case 'K':
			if(!ssld_ssl_ok)
				send_nossl_support(ctl, ctl_buf);
			else
				ssl_new_keys(ctl, ctl_buf);
			break;

		case 'S':
			process_stats(ctl, ctl_buf);
			break;

		case 'Z':
			send_nozlib_support(ctl, ctl_buf);
			break;

		default:
			break;
		}

		op_dlinkDelete(ptr, &ctl->readq);
		op_free(ctl_buf->buf);
		op_free(ctl_buf);
	}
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
		fprintf(stderr, "This is the ophion ssld for internal ircd use.\n");
		fprintf(stderr, "You aren't supposed to run me directly. Exiting.\n");
		exit(1);
	}

	char *end;
	int ctlfd  = (int)strtol(s_ctlfd, &end, 10);
	if(*end)
	{
		fprintf(stderr, "ssld: bad CTL_FD\n");
		exit(1);
	}
	int pipefd = (int)strtol(s_pipe,  &end, 10);
	if(*end)
	{
		fprintf(stderr, "ssld: bad CTL_PIPE\n");
		exit(1);
	}
	ppid = (pid_t)strtol(s_pid, &end, 10);
	if(*end)
	{
		fprintf(stderr, "ssld: bad CTL_PPID\n");
		exit(1);
	}

	int maxfd = maxconn();

#ifndef _WIN32
	for(int x = 0; x < maxfd; x++)
	{
		if(x != ctlfd && x != pipefd && x > 2)
			close(x);
	}

	{
		int x = open("/dev/null", O_RDWR);
		if(x >= 0)
		{
			if(ctlfd != 0 && pipefd != 0) dup2(x, 0);
			if(ctlfd != 1 && pipefd != 1) dup2(x, 1);
			if(ctlfd != 2 && pipefd != 2) dup2(x, 2);
			if(x > 2) close(x);
		}
	}
#endif

	setup_signals();
	op_lib_init(NULL, NULL, NULL, 0, maxfd, 1024, 4096);
	op_init_rawbuffers(1024);
	op_init_prng(NULL, OP_PRNG_DEFAULT);

	ssld_ssl_ok = op_supports_ssl();

	mod_ctl          = op_malloc(sizeof(mod_ctl_t));
	mod_ctl->F       = op_open(ctlfd,  OP_FD_SOCKET, "ircd control socket");
	mod_ctl->F_pipe  = op_open(pipefd, OP_FD_PIPE,   "ircd pipe");
	op_set_nb(mod_ctl->F);
	op_set_nb(mod_ctl->F_pipe);

	op_event_addish("clean_dead_conns",   clean_dead_conns,   NULL, PERIODIC_SECS);
	op_event_add("check_handshake_flood", check_handshake_flood, NULL, PERIODIC_SECS);

	read_pipe_ctl(mod_ctl->F_pipe, NULL);
	mod_read_ctl(mod_ctl->F, mod_ctl);
	send_version(mod_ctl);

	if(!ssld_ssl_ok)
	{
		/* No TLS support — tell ircd and let the event loop drain the
		 * write queue before we exit so the 'U' message is delivered. */
		send_no_support(mod_ctl);
		op_lib_loop(0);
		exit(1);
	}

	/* zlib is never supported; always notify the ircd */
	send_nozlib_support(mod_ctl, NULL);

	op_lib_loop(0);
	return 0;
}

/* -------------------------------------------------------------------------
 * Signal handling
 * ------------------------------------------------------------------------- */

#ifndef _WIN32
static void
dummy_handler(int sig)
{
	(void)sig;
}
#endif

static void
setup_signals(void)
{
#ifndef _WIN32
	struct sigaction act;

	act.sa_flags   = SA_RESTART;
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
