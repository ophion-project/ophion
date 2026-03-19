/*
 *  Ophion IRC Daemon
 *  helper.c: Starts and deals with ircd helpers
 *
 *  Copyright (C) 2006 Aaron Sethman <androsyn@ratbox.org>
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

struct _op_helper
{
	buf_head_t sendq;
	buf_head_t recvq;
	op_fde_t *ifd;
	op_fde_t *ofd;
	pid_t pid;
	int fork_count;
	op_helper_cb *read_cb;
	op_helper_cb *error_cb;
};


/* setup all the stuff a new child needs */
op_helper *
op_helper_child(op_helper_cb * read_cb, op_helper_cb * error_cb, log_cb * ilog,
		restart_cb * irestart, die_cb * idie, size_t lb_heap_size,
		size_t dh_size, size_t fd_heap_size)
{
	op_helper *helper;
	int maxfd, x = 0;
	int ifd, ofd;
	char *tifd, *tofd, *tmaxfd;

	tifd = getenv("IFD");
	tofd = getenv("OFD");
	tmaxfd = getenv("MAXFD");

	if (tifd == NULL || tofd == NULL || tmaxfd == NULL)
		return NULL;

	helper = op_malloc(sizeof(op_helper));
	ifd = (int)strtol(tifd, NULL, 10);
	ofd = (int)strtol(tofd, NULL, 10);
	maxfd = (int)strtol(tmaxfd, NULL, 10);

#ifndef _WIN32
	for (x = 0; x < maxfd; x++)
	{
		if (x != ifd && x != ofd)
			close(x);
	}
	x = open("/dev/null", O_RDWR);
	if (x < 0)
	{
		op_free(helper);
		return NULL;
	}
	if (ifd != 0 && ofd != 0)
		dup2(x, 0);
	if (ifd != 1 && ofd != 1)
		dup2(x, 1);
	if (ifd != 2 && ofd != 2)
		dup2(x, 2);
	if (x > 2)		/* don't undo what we just did */
		close(x);
#else
	(void) x;	/* shut gcc up */
#endif

	op_lib_init(ilog, irestart, idie, 0, maxfd, dh_size, fd_heap_size);
	op_linebuf_init(lb_heap_size);
	op_linebuf_newbuf(&helper->sendq);
	op_linebuf_newbuf(&helper->recvq);

	helper->ifd = op_open(ifd, OP_FD_PIPE, "incoming connection");
	helper->ofd = op_open(ofd, OP_FD_PIPE, "outgoing connection");
	op_set_nb(helper->ifd);
	op_set_nb(helper->ofd);

	helper->read_cb = read_cb;
	helper->error_cb = error_cb;
	return helper;
}

/*
 * op_helper_start
 * starts a new ircd helper
 * note that this function doesn't start reading — that's the job of the caller
 */

op_helper *
op_helper_start(const char *name, const char *fullpath, op_helper_cb * read_cb,
		op_helper_cb * error_cb)
{
	op_helper *helper;
	const char *parv[2];
	char buf[128];
	char fx[16], fy[16];
	op_fde_t *in_f[2];
	op_fde_t *out_f[2];
	pid_t pid;

	if (access(fullpath, X_OK) == -1)
		return NULL;

	helper = op_malloc(sizeof(op_helper));

	snprintf(buf, sizeof(buf), "%s helper - read", name);
	if (op_pipe(&in_f[0], &in_f[1], buf) < 0)
	{
		op_free(helper);
		return NULL;
	}
	snprintf(buf, sizeof(buf), "%s helper - write", name);
	if (op_pipe(&out_f[0], &out_f[1], buf) < 0)
	{
		/* Close the first pipe pair before abandoning the helper. */
		op_close(in_f[0]);
		op_close(in_f[1]);
		op_free(helper);
		return NULL;
	}

	snprintf(fx, sizeof(fx), "%d", op_get_fd(in_f[1]));
	snprintf(fy, sizeof(fy), "%d", op_get_fd(out_f[0]));

	op_set_nb(in_f[0]);
	op_set_nb(in_f[1]);
	op_set_nb(out_f[0]);
	op_set_nb(out_f[1]);

	op_setenv("IFD", fy, 1);
	op_setenv("OFD", fx, 1);
	op_setenv("MAXFD", "256", 1);

	snprintf(buf, sizeof(buf), "-ircd %s daemon", name);
	parv[0] = buf;
	parv[1] = NULL;

#ifdef _WIN32
	SetHandleInformation((HANDLE) op_get_fd(in_f[1]), HANDLE_FLAG_INHERIT, 1);
	SetHandleInformation((HANDLE) op_get_fd(out_f[0]), HANDLE_FLAG_INHERIT, 1);
#endif

	pid = op_spawn_process(fullpath, (const char **)parv);

	if (pid == -1)
	{
		op_close(in_f[0]);
		op_close(in_f[1]);
		op_close(out_f[0]);
		op_close(out_f[1]);
		op_free(helper);
		return NULL;
	}

	op_close(in_f[1]);
	op_close(out_f[0]);

	op_linebuf_newbuf(&helper->sendq);
	op_linebuf_newbuf(&helper->recvq);

	helper->ifd = in_f[0];
	helper->ofd = out_f[1];
	helper->read_cb = read_cb;
	helper->error_cb = error_cb;
	helper->fork_count = 0;
	helper->pid = pid;

	return helper;
}


void
op_helper_restart(op_helper *helper)
{
	helper->error_cb(helper);
}


static void
op_helper_write_sendq(op_fde_t *F, void *helper_ptr)
{
	op_helper *helper = helper_ptr;
	int retlen;

	if (op_linebuf_len(&helper->sendq) > 0)
	{
		while ((retlen = op_linebuf_flush(F, &helper->sendq)) > 0)
			;
		if (retlen == 0 || (retlen < 0 && !op_ignore_errno(errno)))
		{
			op_helper_restart(helper);
			return;
		}
	}

	if (op_linebuf_len(&helper->sendq) > 0)
		op_setselect(helper->ofd, OP_SELECT_WRITE, op_helper_write_sendq, helper);
}

void
op_helper_write_queue(op_helper *helper, const char *format, ...)
{
	va_list ap;
	op_strf_t strings = { .format = format, .format_args = &ap, .next = NULL };

	va_start(ap, format);
	op_linebuf_put(&helper->sendq, &strings);
	va_end(ap);
}

void
op_helper_write_flush(op_helper *helper)
{
	op_helper_write_sendq(helper->ofd, helper);
}


void
op_helper_write(op_helper *helper, const char *format, ...)
{
	va_list ap;
	op_strf_t strings = { .format = format, .format_args = &ap, .next = NULL };

	va_start(ap, format);
	op_linebuf_put(&helper->sendq, &strings);
	va_end(ap);

	op_helper_write_flush(helper);
}

static void
op_helper_read_cb(op_fde_t *F __attribute__((unused)), void *data)
{
	op_helper *helper = (op_helper *)data;
	static char buf[32768];
	int length;
	if (helper == NULL)
		return;

	while ((length = op_read(helper->ifd, buf, sizeof(buf))) > 0)
	{
		op_linebuf_parse(&helper->recvq, buf, length, 0);
		helper->read_cb(helper);
	}

	if (length == 0 || (length < 0 && !op_ignore_errno(errno)))
	{
		op_helper_restart(helper);
		return;
	}

	op_setselect(helper->ifd, OP_SELECT_READ, op_helper_read_cb, helper);
}

void
op_helper_run(op_helper *helper)
{
	if (helper == NULL)
		return;
	op_helper_read_cb(helper->ifd, helper);
}


void
op_helper_close(op_helper *helper)
{
	if (helper == NULL)
		return;
	op_kill(helper->pid, SIGKILL);
	op_close(helper->ifd);
	op_close(helper->ofd);
	op_free(helper);
}

int
op_helper_read(op_helper *helper, void *buf, size_t bufsize)
{
	return op_linebuf_get(&helper->recvq, buf, bufsize, LINEBUF_COMPLETE, LINEBUF_PARSED);
}

void
op_helper_loop(op_helper *helper, long delay)
{
	op_helper_run(helper);
	while (1)
	{
		op_lib_loop(delay);
	}
}
