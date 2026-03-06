/*
 *  libop: ophion support library.
 *  linebuf.c: Maintains linebuffers.
 *
 *  Copyright (C) 2001-2002 Adrian Chadd <adrian@creative.net.au>
 *  Copyright (C) 2002 Hybrid Development Team
 *  Copyright (C) 2002-2005 ircd-ratbox development team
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
 *
 */

#include <libop_config.h>
#include <op_lib.h>
#include <commio-int.h>

static op_bh *op_linebuf_heap;

static int bufline_count = 0;

/*
 * op_linebuf_init
 *
 * Initialise the linebuf mechanism.
 */
__attribute__((cold))
void
op_linebuf_init(size_t heap_size)
{
	op_linebuf_heap = op_bh_create(sizeof(buf_line_t), heap_size, "libop_linebuf_heap");
}

static __attribute__((hot)) buf_line_t *
op_linebuf_allocate(void)
{
	return op_bh_alloc(op_linebuf_heap);
}

static __attribute__((hot)) void
op_linebuf_free(buf_line_t *restrict p)
{
	op_bh_free(op_linebuf_heap, p);
}

/*
 * op_linebuf_new_line
 *
 * Create a new line and link it to the given linebuf.
 * It will be initially empty.
 */
static __attribute__((hot)) buf_line_t *
op_linebuf_new_line(buf_head_t *restrict bufhead)
{
	buf_line_t *bufline = op_linebuf_allocate();
	++bufline_count;

	/* Stick it at the end of the buf list */
	op_dlinkAddTailAlloc(bufline, &bufhead->list);
	bufline->refcount++;

	/* Update the allocated size */
	bufhead->alloclen++;
	bufhead->numlines++;

	return bufline;
}

/*
 * op_linebuf_done_line
 *
 * We've finished with the given line; deallocate it.
 */
static __attribute__((hot)) void
op_linebuf_done_line(buf_head_t *restrict bufhead, buf_line_t *restrict bufline,
                     op_dlink_node *restrict node)
{
	/* Remove it from the linked list */
	op_dlinkDestroy(node, &bufhead->list);

	/* Update the allocated size */
	bufhead->alloclen--;
	bufhead->len -= bufline->len;
	lop_assert(bufhead->len >= 0);
	bufhead->numlines--;

	bufline->refcount--;

	if (__builtin_expect(bufline->refcount == 0, 1))
	{
		--bufline_count;
		lop_assert(bufline_count >= 0);
		op_linebuf_free(bufline);
	}
}

/*
 * op_linebuf_skip_crlf
 *
 * Skip to end of line or the CRLFs; return the number of bytes consumed.
 * Handles both the content bytes and the trailing CR/LF characters.
 */
static __attribute__((hot)) inline int
op_linebuf_skip_crlf(const char *restrict ch, int len)
{
	int orig_len = len;

	/* Skip until the first CR or LF */
	for (; len; len--, ch++)
	{
		if (__builtin_expect((*ch == '\r') | (*ch == '\n'), 0))
			break;
	}

	/* Skip the trailing CR/LF run */
	for (; len; len--, ch++)
	{
		if ((*ch != '\r') & (*ch != '\n'))
			break;
	}
	lop_assert(orig_len > len);
	return (orig_len - len);
}

/*
 * op_linebuf_newbuf
 *
 * Initialise a new buffer head.
 */
__attribute__((cold))
void
op_linebuf_newbuf(buf_head_t *restrict bufhead)
{
	memset(bufhead, 0, sizeof(buf_head_t));
}

/*
 * op_linebuf_donebuf
 *
 * Flush all the lines associated with this buffer.
 */
__attribute__((hot))
void
op_linebuf_donebuf(buf_head_t *restrict bufhead)
{
	while (__builtin_expect(bufhead->list.head != NULL, 1))
	{
		op_linebuf_done_line(bufhead,
		                     (buf_line_t *)bufhead->list.head->data,
		                     bufhead->list.head);
	}
}

/*
 * op_linebuf_copy_line
 *
 * Copy one message's worth of data into bufline, stripping CRLF from the
 * end.  Returns the number of bytes consumed from the input stream (which
 * includes any trailing CRLF).  A return of 0 means the buffer is already
 * terminated; -1 signals an internal error.
 */
static __attribute__((hot)) int
op_linebuf_copy_line(buf_head_t *restrict bufhead, buf_line_t *restrict bufline,
                     const char *restrict data, int len)
{
	int cpylen;
	int clen;
	char *bufch = bufline->buf + bufline->len;

	bufline->raw = 0;
	lop_assert(bufline->len <= LINEBUF_SIZE);
	if (__builtin_expect(bufline->terminated == 1, 0))
		return 0;

	clen = cpylen = op_linebuf_skip_crlf(data, len);
	if (__builtin_expect(clen == -1, 0))
		return -1;

	/* Overflow path — rare */
	if (__builtin_expect(cpylen > (LINEBUF_SIZE - bufline->len), 0))
	{
		cpylen = LINEBUF_SIZE - bufline->len;
		if (__builtin_expect(cpylen < 0, 0))
			return -1; /* lop_assert above guarantees this; gives compiler a proven lower bound */
		memcpy(bufch, data, cpylen);
		bufline->buf[LINEBUF_SIZE] = '\0';
		bufch = bufline->buf + LINEBUF_SIZE - 1;
		while (cpylen && (*bufch == '\r' || *bufch == '\n'))
		{
			*bufch = '\0';
			cpylen--;
			bufch--;
		}
		bufline->terminated = 1;
		bufline->len = LINEBUF_SIZE;
		bufhead->len += LINEBUF_SIZE;
		return clen;
	}

	memcpy(bufch, data, cpylen);
	bufch += cpylen;
	*bufch = '\0';
	bufch--;

	if (*bufch != '\r' && *bufch != '\n')
	{
		/* No linefeed yet — wait for more data */
		bufhead->len += cpylen;
		bufline->len += cpylen;
		bufline->terminated = 0;
		return clen;
	}

	/* Strip trailing CRLF */
	while (cpylen && (*bufch == '\r' || *bufch == '\n'))
	{
		*bufch = '\0';
		cpylen--;
		bufch--;
	}

	bufline->terminated = 1;
	bufhead->len += cpylen;
	bufline->len += cpylen;
	return clen;
}

/*
 * op_linebuf_copy_raw
 *
 * Copy as much data as possible directly into a linebuf, splitting at
 * \r\n but without altering any data.
 */
static __attribute__((hot)) int
op_linebuf_copy_raw(buf_head_t *restrict bufhead, buf_line_t *restrict bufline,
                    const char *restrict data, int len)
{
	int cpylen;
	int clen;
	char *bufch = bufline->buf + bufline->len;

	bufline->raw = 1;
	lop_assert(bufline->len <= LINEBUF_SIZE);
	if (__builtin_expect(bufline->terminated == 1, 0))
		return 0;

	clen = cpylen = op_linebuf_skip_crlf(data, len);
	if (__builtin_expect(clen == -1, 0))
		return -1;

	/* Overflow path — rare */
	if (__builtin_expect(cpylen > (LINEBUF_SIZE - bufline->len), 0))
	{
		clen = LINEBUF_SIZE - bufline->len;
		memcpy(bufch, data, clen);
		bufline->buf[LINEBUF_SIZE] = '\0';
		bufline->terminated = 1;
		bufline->len = LINEBUF_SIZE;
		bufhead->len += LINEBUF_SIZE;
		return cpylen;
	}

	memcpy(bufch, data, cpylen);
	bufch += cpylen;
	*bufch = '\0';
	bufch--;

	if (*bufch != '\r' && *bufch != '\n')
	{
		/* No linefeed yet */
		bufhead->len += cpylen;
		bufline->len += cpylen;
		bufline->terminated = 0;
		return clen;
	}

	bufline->terminated = 1;
	bufhead->len += cpylen;
	bufline->len += cpylen;
	return clen;
}

/*
 * op_linebuf_parse
 *
 * Break a raw input buffer into one or more buf_line_t objects, splitting
 * at CRLF boundaries.  Returns the number of lines parsed, or -1 on error.
 */
__attribute__((hot))
int
op_linebuf_parse(buf_head_t *restrict bufhead, char *restrict data, int len, int raw)
{
	buf_line_t *bufline;
	int cpylen;
	int linecnt = 0;

	/* If we have a partial buffer, try to fill it first */
	if (bufhead->list.tail != NULL)
	{
		bufline = bufhead->list.tail->data;

		if (!raw)
			cpylen = op_linebuf_copy_line(bufhead, bufline, data, len);
		else
			cpylen = op_linebuf_copy_raw(bufhead, bufline, data, len);

		if (__builtin_expect(cpylen == -1, 0))
			return -1;

		linecnt++;
		if (cpylen == len)
			return linecnt;

		len -= cpylen;
		lop_assert(len >= 0);
		data += cpylen;
	}

	while (len > 0)
	{
		bufline = op_linebuf_new_line(bufhead);

		if (!raw)
			cpylen = op_linebuf_copy_line(bufhead, bufline, data, len);
		else
			cpylen = op_linebuf_copy_raw(bufhead, bufline, data, len);

		if (__builtin_expect(cpylen == -1, 0))
			return -1;

		len -= cpylen;
		lop_assert(len >= 0);
		data += cpylen;
		linecnt++;
	}
	return linecnt;
}

/*
 * op_linebuf_get
 *
 * Get the next complete line from bufhead, copying it into buf.
 * Returns the number of bytes copied, or 0 if no complete line is available.
 */
__attribute__((hot))
int
op_linebuf_get(buf_head_t *restrict bufhead, char *restrict buf, int buflen,
               int partial, int raw)
{
	buf_line_t *bufline;
	int cpylen;
	char *start, *ch;

	for (;;)
	{
		if (__builtin_expect(bufhead->list.head == NULL, 0))
			return 0;

		bufline = bufhead->list.head->data;

		if (!(partial || bufline->terminated))
			return 0;

		cpylen = (buflen < bufline->len) ? buflen - 1 : bufline->len;

		start = bufline->buf;

		/* Strip leading/trailing EOL from raw lines when caller wants parsed */
		if (bufline->raw && !raw)
		{
			while (cpylen && (*start == '\r' || *start == '\n'))
			{
				start++;
				cpylen--;
			}
			ch = &start[cpylen - 1];
			while (cpylen && (*ch == '\r' || *ch == '\n'))
			{
				ch--;
				cpylen--;
			}
		}

		/* Bare CRLF lines produce cpylen == 0; discard silently */
		if (__builtin_expect(cpylen == 0, 0))
		{
			op_linebuf_done_line(bufhead, bufline, bufhead->list.head);
			continue;
		}

		memcpy(buf, start, cpylen);

		if (!raw)
			buf[cpylen] = '\0';

		lop_assert(cpylen >= 0);

		op_linebuf_done_line(bufhead, bufline, bufhead->list.head);

		return cpylen;
	}
}

/*
 * op_linebuf_attach
 *
 * Attach the lines in new to bufhead without copying data (reference counting).
 */
__attribute__((hot))
void
op_linebuf_attach(buf_head_t *restrict bufhead, buf_head_t *restrict new)
{
	op_dlink_node *ptr;
	buf_line_t *line;

	OP_DLINK_FOREACH(ptr, new->list.head)
	{
		line = ptr->data;
		op_dlinkAddTailAlloc(line, &bufhead->list);

		bufhead->alloclen++;
		bufhead->len += line->len;
		bufhead->numlines++;

		line->refcount++;
	}
}

/*
 * op_linebuf_put
 *
 * Append a formatted string (via op_strf_t chain) as a new terminated line.
 */
__attribute__((hot))
void
op_linebuf_put(buf_head_t *restrict bufhead, const op_strf_t *restrict strings)
{
	buf_line_t *bufline;
	size_t len = 0;
	int ret;

	/* make sure the previous line is terminated */
	if (bufhead->list.tail)
	{
		bufline = bufhead->list.tail->data;
		lop_assert(bufline->terminated);
	}

	bufline = op_linebuf_new_line(bufhead);

	ret = op_fsnprint(bufline->buf, LINEBUF_SIZE + 1, strings);
	if (ret > 0)
		len += (size_t)ret;

	if (len > LINEBUF_SIZE)
		len = LINEBUF_SIZE;

	/* Add trailing CRLF */
	bufline->buf[len++] = '\r';
	bufline->buf[len++] = '\n';
	bufline->buf[len]   = '\0';

	bufline->terminated = 1;
	bufline->len = (int)len;
	bufhead->len += (int)len;
}

/*
 * op_linebuf_unref
 *
 * Drop one reference to a buf_line_t.  Used by op_sendbuf when it is done
 * with a zero-copy TX reference.  If the refcount reaches zero the line is
 * freed back to the linebuf heap.
 */
__attribute__((hot))
void
op_linebuf_unref(buf_line_t *restrict line)
{
	line->refcount--;
	if (__builtin_expect(line->refcount == 0, 1))
	{
		--bufline_count;
		lop_assert(bufline_count >= 0);
		op_linebuf_free(line);
	}
}

/*
 * op_linebuf_peek
 *
 * Return a read-only pointer to the first complete (terminated) line in
 * bufhead without copying or consuming it.  Returns NULL if no complete
 * line is available.
 */
__attribute__((hot))
const buf_line_t *
op_linebuf_peek(buf_head_t *restrict bufhead)
{
	if (__builtin_expect(bufhead->list.head == NULL, 0))
		return NULL;

	const buf_line_t *line = bufhead->list.head->data;
	if (__builtin_expect(!line->terminated, 0))
		return NULL;

	return line;
}

/*
 * op_linebuf_consume
 *
 * Remove and free the first line from bufhead.  Designed to pair with
 * op_linebuf_peek.
 */
__attribute__((hot))
void
op_linebuf_consume(buf_head_t *restrict bufhead)
{
	if (__builtin_expect(bufhead->list.head == NULL, 0))
		return;

	op_linebuf_done_line(bufhead,
	                     (buf_line_t *)bufhead->list.head->data,
	                     bufhead->list.head);
}

/*
 * op_linebuf_flush
 *
 * Flush data to the socket.  Uses writev(2) scatter-gather when available
 * to batch multiple lines into a single syscall, minimising context switches
 * on the hot send path.
 *
 * Returns the number of bytes written, 0 on EWOULDBLOCK, or -1 on error
 * (errno is set appropriately).
 */
__attribute__((hot))
int
op_linebuf_flush(op_fde_t *restrict F, buf_head_t *restrict bufhead)
{
	buf_line_t *bufline;
	int retval;

#ifdef HAVE_WRITEV
	if (!op_fd_ssl(F))
	{
		op_dlink_node *ptr;
		int x = 0, y;
		size_t sxret;
		static struct op_iovec vec[OP_UIO_MAXIOV];

		memset(vec, 0, sizeof(vec));

		if (__builtin_expect(bufhead->list.head == NULL, 0))
		{
			errno = EWOULDBLOCK;
			return -1;
		}

		ptr = bufhead->list.head;
		bufline = ptr->data;

		if (!bufline->terminated)
		{
			errno = EWOULDBLOCK;
			return -1;
		}

		vec[x].iov_base = bufline->buf + bufhead->writeofs;
		vec[x++].iov_len = (size_t)bufline->len - bufhead->writeofs;
		ptr = ptr->next;

		/* Batch up to OP_UIO_MAXIOV contiguous terminated lines */
		while (x < OP_UIO_MAXIOV && ptr != NULL)
		{
			bufline = ptr->data;
			if (!bufline->terminated)
				break;
			vec[x].iov_base = bufline->buf;
			vec[x].iov_len  = (size_t)bufline->len;
			ptr = ptr->next;
			x++;
		}

		if (__builtin_expect(x == 0, 0))
		{
			errno = EWOULDBLOCK;
			return -1;
		}

		retval = op_writev(F, vec, x);
		if (retval <= 0)
			return retval;
		sxret = (size_t)retval;

		ptr = bufhead->list.head;

		for (y = 0; y < x; y++)
		{
			bufline = ptr->data;
			size_t remaining = (size_t)bufline->len - bufhead->writeofs;

			if (sxret >= remaining)
			{
				sxret -= remaining;
				ptr = ptr->next;
				op_linebuf_done_line(bufhead, bufline, bufhead->list.head);
				bufhead->writeofs = 0;
			}
			else
			{
				bufhead->writeofs += sxret;
				break;
			}
		}

		return retval;
	}
#endif /* HAVE_WRITEV */

	/* Non-writev / SSL path */
	if (__builtin_expect(bufhead->list.head == NULL, 0))
	{
		errno = EWOULDBLOCK;
		return -1;
	}

	bufline = bufhead->list.head->data;

	if (!bufline->terminated)
	{
		errno = EWOULDBLOCK;
		return -1;
	}

	retval = op_write(F, bufline->buf + bufhead->writeofs,
	                  (int)((size_t)bufline->len - bufhead->writeofs));

	if (retval <= 0)
		return retval;

	bufhead->writeofs += (size_t)retval;

	if (bufhead->writeofs == (size_t)bufline->len)
	{
		bufhead->writeofs = 0;
		lop_assert(bufhead->len >= 0);
		op_linebuf_done_line(bufhead, bufline, bufhead->list.head);
	}

	return retval;
}

/*
 * op_count_op_linebuf_memory
 *
 * Report linebuf heap statistics for stats output.
 */
__attribute__((cold))
void
op_count_op_linebuf_memory(size_t *count, size_t *op_linebuf_memory_used)
{
	op_bh_usage(op_linebuf_heap, count, NULL, op_linebuf_memory_used, NULL);
}
