/*
 *  Ophion IRC Daemon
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
 * Initialise the linebuf mechanism
 */

void
op_linebuf_init(size_t heap_size)
{
	op_linebuf_heap = op_bh_create(sizeof(buf_line_t), heap_size, "libop_linebuf_heap");
}

static buf_line_t *
op_linebuf_allocate(void)
{
	buf_line_t *t;
	t = op_bh_alloc(op_linebuf_heap);
	return (t);

}

static void
op_linebuf_free(buf_line_t * p)
{
	op_bh_free(op_linebuf_heap, p);
}

/*
 * op_linebuf_new_line
 *
 * Create a new line, and link it to the given linebuf.
 * It will be initially empty.
 */
static buf_line_t *
op_linebuf_new_line(buf_head_t * bufhead)
{
	buf_line_t *bufline;

	bufline = op_linebuf_allocate();
	if(bufline == NULL)
		return NULL;
	++bufline_count;

	/* Stick it at the end of the buf list */
	op_dlinkAddTailAlloc(bufline, &bufhead->list);
	bufline->refcount++;

	/* And finally, update the allocated size */
	bufhead->alloclen++;
	bufhead->numlines++;

	return bufline;
}


/*
 * op_linebuf_done_line
 *
 * We've finished with the given line, so deallocate it
 */
static void
op_linebuf_done_line(buf_head_t * bufhead, buf_line_t * bufline, op_dlink_node *node)
{
	/* Remove it from the linked list */
	op_dlinkDestroy(node, &bufhead->list);

	/* Update the allocated size */
	bufhead->alloclen--;
	bufhead->len -= bufline->len;
	lop_assert(bufhead->len >= 0);
	bufhead->numlines--;

	bufline->refcount--;
	lop_assert(bufline->refcount >= 0);

	if(bufline->refcount == 0)
	{
		/* and finally, deallocate the buf */
		--bufline_count;
		lop_assert(bufline_count >= 0);
		op_linebuf_free(bufline);
	}
}


/*
 * skip to end of line or the crlfs, return the number of bytes ..
 */
static inline int
op_linebuf_skip_crlf(const char *ch, int len)
{
	int orig_len = len;

	/* First, skip until the first non-CRLF */
	for(; len; len--, ch++)
	{
		if(*ch == '\r')
			break;
		else if(*ch == '\n')
			break;
	}

	/* Then, skip until the last CRLF */
	for(; len; len--, ch++)
	{
		if((*ch != '\r') && (*ch != '\n'))
			break;
	}
	lop_assert(orig_len > len);
	return (orig_len - len);
}



/*
 * op_linebuf_newbuf
 *
 * Initialise the new buffer
 */
void
op_linebuf_newbuf(buf_head_t * bufhead)
{
	/* not much to do right now :) */
	memset(bufhead, 0, sizeof(buf_head_t));
}

/*
 * op_linebuf_donebuf
 *
 * Flush all the lines associated with this buffer
 */
void
op_linebuf_donebuf(buf_head_t * bufhead)
{
	while(bufhead->list.head != NULL)
	{
		op_linebuf_done_line(bufhead, (buf_line_t *) bufhead->list.head->data,
				     bufhead->list.head);
	}
}

/*
 * op_linebuf_copy_line
 *
 * Okay..this functions comments made absolutely no sense.
 *
 * Basically what we do is this.  Find the first chunk of text
 * and then scan for a CRLF.  If we didn't find it, but we didn't
 * overflow our buffer..we wait for some more data.
 * If we found a CRLF, we replace them with a \0 character.
 * If we overflowed, we copy the most our buffer can handle, terminate
 * it with a \0 and return.
 *
 * The return value is the amount of data we consumed.  This could
 * be different than the size of the linebuffer, as when we discard
 * the overflow, we don't want to process it again.
 *
 * This still sucks in my opinion, but it seems to work.
 *
 * -Aaron
 */
static int
op_linebuf_copy_line(buf_head_t * bufhead, buf_line_t * bufline, const char *data, int len)
{
	int cpylen = 0;		/* how many bytes we've copied */
	const char *ch = data;	/* Pointer to where we are in the read data */
	char *bufch = bufline->buf + bufline->len;
	int clen = 0;		/* how many bytes we've processed,
				   and don't ever want to see again.. */

	/* If its full or terminated, ignore it */

	bufline->raw = 0;
	lop_assert(bufline->len <= LINEBUF_SIZE);
	if(bufline->terminated == 1)
		return 0;

	clen = cpylen = op_linebuf_skip_crlf(ch, len);
	if(clen == -1)
		return -1;

	/* This is the ~overflow case..This doesn't happen often.. */
	if(cpylen > (LINEBUF_SIZE - bufline->len))
	{
		cpylen = LINEBUF_SIZE - bufline->len;
		memcpy(bufch, ch, cpylen);
		bufline->buf[LINEBUF_SIZE] = '\0';
		bufch = bufline->buf + LINEBUF_SIZE - 1;
		while(cpylen && (*bufch == '\r' || *bufch == '\n'))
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

	memcpy(bufch, ch, cpylen);
	bufch += cpylen;
	*bufch = '\0';
	bufch--;

	if(*bufch != '\r' && *bufch != '\n')
	{
		/* No linefeed, bail for the next time */
		bufhead->len += cpylen;
		bufline->len += cpylen;
		bufline->terminated = 0;
		return clen;
	}

	/* Yank the CRLF off this, replace with a \0 */
	while(cpylen && (*bufch == '\r' || *bufch == '\n'))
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
 * Copy as much data as possible directly into a linebuf,
 * splitting at \r\n, but without altering any data.
 *
 */
static int
op_linebuf_copy_raw(buf_head_t * bufhead, buf_line_t * bufline, const char *data, int len)
{
	int cpylen = 0;		/* how many bytes we've copied */
	const char *ch = data;	/* Pointer to where we are in the read data */
	char *bufch = bufline->buf + bufline->len;
	int clen = 0;		/* how many bytes we've processed,
				   and don't ever want to see again.. */

	/* If its full or terminated, ignore it */

	bufline->raw = 1;
	lop_assert(bufline->len <= LINEBUF_SIZE);
	if(bufline->terminated == 1)
		return 0;

	clen = cpylen = op_linebuf_skip_crlf(ch, len);
	if(clen == -1)
		return -1;

	/* This is the overflow case..This doesn't happen often.. */
	if(cpylen > (LINEBUF_SIZE - bufline->len))
	{
		clen = LINEBUF_SIZE - bufline->len;
		memcpy(bufch, ch, clen);
		bufline->buf[LINEBUF_SIZE] = '\0';
		bufline->terminated = 1;
		bufline->len = LINEBUF_SIZE;
		bufhead->len += LINEBUF_SIZE;
		return clen;
	}

	memcpy(bufch, ch, cpylen);
	bufch += cpylen;
	*bufch = '\0';
	bufch--;

	if(*bufch != '\r' && *bufch != '\n')
	{
		/* No linefeed, bail for the next time */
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
 * Take a given buffer and break out as many buffers as we can.
 * If we find a CRLF, we terminate that buffer and create a new one.
 * If we don't find a CRLF whilst parsing a buffer, we don't mark it
 * 'finished', so the next loop through we can continue appending ..
 *
 * A few notes here, which you'll need to understand before continuing.
 *
 * - right now I'm only dealing with single sized buffers. Later on,
 *   I might consider chaining buffers together to get longer "lines"
 *   but seriously, I don't see the advantage right now.
 *
 * - This *is* designed to turn into a reference-counter-protected setup
 *   to dodge copious copies.
 */
int
op_linebuf_parse(buf_head_t * bufhead, char *data, int len, int raw)
{
	buf_line_t *bufline;
	int cpylen;
	int linecnt = 0;

	/* First, if we have a partial buffer, try to squeze data into it */
	if(bufhead->list.tail != NULL)
	{
		/* Check we're doing the partial buffer thing */
		bufline = bufhead->list.tail->data;
		/* just try, the worst it could do is *reject* us .. */
		if(!raw)
			cpylen = op_linebuf_copy_line(bufhead, bufline, data, len);
		else
			cpylen = op_linebuf_copy_raw(bufhead, bufline, data, len);

		if(cpylen == -1)
			return -1;

		linecnt++;
		/* If we've copied the same as what we've got, quit now */
		if(cpylen == len)
			return linecnt;	/* all the data done so soon? */

		/* Skip the data and update len .. */
		len -= cpylen;
		lop_assert(len >= 0);
		data += cpylen;
	}

	/* Next, the loop */
	while(len > 0)
	{
		/* We obviously need a new buffer, so .. */
		bufline = op_linebuf_new_line(bufhead);

		/* And parse */
		if(!raw)
			cpylen = op_linebuf_copy_line(bufhead, bufline, data, len);
		else
			cpylen = op_linebuf_copy_raw(bufhead, bufline, data, len);

		if(cpylen == -1)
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
 * get the next buffer from our line. For the time being it will copy
 * data into the given buffer and free the underlying linebuf.
 */
int
op_linebuf_get(buf_head_t * bufhead, char *buf, int buflen, int partial, int raw)
{
	buf_line_t *bufline;
	int cpylen;
	char *start, *ch;

	for(;;)
	{
		/* make sure we have a line */
		if(bufhead->list.head == NULL)
			return 0;	/* Obviously not.. hrm. */

		bufline = bufhead->list.head->data;

		/* make sure that the buffer was actually *terminated */
		if(!(partial || bufline->terminated))
			return 0;	/* Wait for more data! */

		if(buflen < bufline->len)
			cpylen = buflen - 1;
		else
			cpylen = bufline->len;

		/* Copy it */
		start = bufline->buf;

		/* if we left extraneous '\r\n' characters in the string,
		 * and we don't want to read the raw data, clean up the string.
		 */
		if(bufline->raw && !raw)
		{
			/* skip leading EOL characters */
			while(cpylen && (*start == '\r' || *start == '\n'))
			{
				start++;
				cpylen--;
			}
			/* skip trailing EOL characters */
			ch = &start[cpylen - 1];
			while(cpylen && (*ch == '\r' || *ch == '\n'))
			{
				ch--;
				cpylen--;
			}
		}

		/* Empty lines (bare CRLF) produce cpylen == 0.  Silently
		 * discard them and try the next line so that callers never
		 * mistake an empty line for "no data available". */
		if(cpylen == 0)
		{
			/* Deallocate the line before looping */
			op_linebuf_done_line(bufhead, bufline, bufhead->list.head);
			continue;
		}

		memcpy(buf, start, cpylen);

		/* convert CR/LF to NULL */
		if(!raw)
			buf[cpylen] = '\0';

		lop_assert(cpylen >= 0);

		/* Deallocate the line */
		op_linebuf_done_line(bufhead, bufline, bufhead->list.head);

		/* return how much we copied */
		return cpylen;
	}
}

/*
 * op_linebuf_attach
 *
 * attach the lines in a buf_head_t to another buf_head_t
 * without copying the data (using refcounts).
 */
void
op_linebuf_attach(buf_head_t * bufhead, buf_head_t * new)
{
	op_dlink_node *ptr;
	buf_line_t *line;

	OP_DLINK_FOREACH(ptr, new->list.head)
	{
		line = ptr->data;
		op_dlinkAddTailAlloc(line, &bufhead->list);

		/* Update the allocated size */
		bufhead->alloclen++;
		bufhead->len += line->len;
		bufhead->numlines++;

		line->refcount++;
	}
}

/*
 * op_linebuf_put
 *
 * linked list of strings are appended in order.
 */
void
op_linebuf_put(buf_head_t *bufhead, const op_strf_t *strings)
{
	buf_line_t *bufline;
	size_t len = 0;
	int ret;

	/* make sure the previous line is terminated */
	if (bufhead->list.tail) {
		bufline = bufhead->list.tail->data;
		lop_assert(bufline->terminated);
	}

	/* create a new line */
	bufline = op_linebuf_new_line(bufhead);

	ret = op_fsnprint(bufline->buf, LINEBUF_SIZE + 1, strings);
	if (ret > 0)
		len += ret;

	if (len > LINEBUF_SIZE)
		len = LINEBUF_SIZE;

	/* add trailing CRLF */
	bufline->buf[len++] = '\r';
	bufline->buf[len++] = '\n';
	bufline->buf[len] = '\0';

	bufline->terminated = 1;

	bufline->len = len;
	bufhead->len += len;
}

/*
 * op_linebuf_unref
 *
 * Drop one reference to a buf_line_t.  Used by op_sendbuf when it is done
 * with a zero-copy TX reference.  If the refcount reaches zero the line is
 * freed back to the linebuf heap.
 */
void
op_linebuf_unref(buf_line_t *line)
{
	line->refcount--;
	lop_assert(line->refcount >= 0);
	if(line->refcount == 0)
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
 * bufhead without copying or consuming it.  Returns NULL if there is no
 * complete line.
 *
 * The pointer is valid until op_linebuf_consume() or op_linebuf_donebuf()
 * is called on bufhead.
 */
const buf_line_t *
op_linebuf_peek(buf_head_t *bufhead)
{
	if(bufhead->list.head == NULL)
		return NULL;

	buf_line_t *line = bufhead->list.head->data;
	if(!line->terminated)
		return NULL;

	return line;
}

/*
 * op_linebuf_consume
 *
 * Remove and free the first line from bufhead.  Designed to pair with
 * op_linebuf_peek: peek to get a direct pointer, process the data, then
 * consume to advance the queue.
 */
void
op_linebuf_consume(buf_head_t *bufhead)
{
	if(bufhead->list.head == NULL)
		return;

	op_linebuf_done_line(bufhead,
		(buf_line_t *)bufhead->list.head->data,
		bufhead->list.head);
}

/*
 * op_linebuf_flush
 *
 * Flush data to the buffer. It tries to write as much data as possible
 * to the given socket. Any return values are passed straight through.
 * If there is no data in the socket, EWOULDBLOCK is set as an errno
 * rather than returning 0 (which would map to an EOF..)
 *
 * Notes: XXX We *should* have a clue here when a non-full buffer is arrived.
 *        and tag it so that we don't re-schedule another write until
 *        we have a CRLF.
 */
int
op_linebuf_flush(op_fde_t *F, buf_head_t * bufhead)
{
	buf_line_t *bufline;
	int retval;

/*
 * autoconf checks for this..but really just want to use it if we have a
 * native version even if libircd provides a fake version...
 */
#ifdef HAVE_WRITEV
	if(!op_fd_ssl(F))
	{
		op_dlink_node *ptr;
		int x = 0, y;
		int xret;
		static struct op_iovec vec[OP_UIO_MAXIOV];

		memset(vec, 0, sizeof(vec));
		/* Check we actually have a first buffer */
		if(bufhead->list.head == NULL)
		{
			/* nope, so we return none .. */
			errno = EWOULDBLOCK;
			return -1;
		}

		ptr = bufhead->list.head;

		bufline = ptr->data;
		if(!bufline->terminated)
		{
			errno = EWOULDBLOCK;
			return -1;

		}

		vec[x].iov_base = bufline->buf + bufhead->writeofs;
		vec[x++].iov_len = bufline->len - bufhead->writeofs;
		ptr = ptr->next;

		do
		{
			if(ptr == NULL)
				break;

			bufline = ptr->data;
			if(!bufline->terminated)
				break;

			vec[x].iov_base = bufline->buf;
			vec[x].iov_len = bufline->len;
			ptr = ptr->next;

		}
		while(++x < OP_UIO_MAXIOV);

		if(x == 0)
		{
			errno = EWOULDBLOCK;
			return -1;
		}

		xret = retval = op_writev(F, vec, x);
		if(retval <= 0)
			return retval;

		ptr = bufhead->list.head;

		for(y = 0; y < x; y++)
		{
			bufline = ptr->data;

			if(xret >= bufline->len - bufhead->writeofs)
			{
				xret -= bufline->len - bufhead->writeofs;
				ptr = ptr->next;
				op_linebuf_done_line(bufhead, bufline, bufhead->list.head);
				bufhead->writeofs = 0;
			}
			else
			{
				bufhead->writeofs += xret;
				break;
			}
		}

		return retval;
	}
#endif

	/* this is the non-writev case */

	/* Check we actually have a first buffer */
	if(bufhead->list.head == NULL)
	{
		/* nope, so we return none .. */
		errno = EWOULDBLOCK;
		return -1;
	}

	bufline = bufhead->list.head->data;

	/* And that its actually full .. */
	if(!bufline->terminated)
	{
		errno = EWOULDBLOCK;
		return -1;
	}

	/* Now, try writing data */
	retval = op_write(F, bufline->buf + bufhead->writeofs, bufline->len - bufhead->writeofs);

	if(retval <= 0)
		return retval;

	/* we've got data, so update the write offset */
	bufhead->writeofs += retval;

	/* if we've written everything *and* the CRLF, deallocate and update
	   bufhead */
	if(bufhead->writeofs == bufline->len)
	{
		bufhead->writeofs = 0;
		lop_assert(bufhead->len >= 0);
		op_linebuf_done_line(bufhead, bufline, bufhead->list.head);
	}

	/* Return line length */
	return retval;
}



/*
 * count linebufs for stats z
 */

void
op_count_op_linebuf_memory(size_t *count, size_t *op_linebuf_memory_used)
{
	op_bh_usage(op_linebuf_heap, count, NULL, op_linebuf_memory_used, NULL);
}
