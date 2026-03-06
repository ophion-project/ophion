/*
 *  libop: ophion support library.
 *  s_bsd_poll.c: POSIX poll() compatible network routines.
 *
 *  Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 *  Copyright (C) 1996-2002 Hybrid Development Team
 *  Copyright (C) 2001 Adrian Chadd <adrian@creative.net.au>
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

#if defined(HAVE_POLL)
#include <poll.h>

/* Portability: some older Linux headers may lack these aliases. */
#ifndef POLLRDNORM
#define POLLRDNORM POLLIN
#endif
#ifndef POLLWRNORM
#define POLLWRNORM POLLOUT
#endif

struct _pollfd_list
{
	struct pollfd *pollfds;
	int maxindex;   /* highest registered fd index */
	int allocated;  /* number of pollfds allocated */
};

typedef struct _pollfd_list pollfd_list_t;

static pollfd_list_t pollfd_list;

/* -------------------------------------------------------------------------
 * Initialisation
 * ---------------------------------------------------------------------- */

__attribute__((cold))
int
op_setup_fd_poll(op_fde_t *F __attribute__((unused)))
{
	return 0;
}

/*
 * op_init_netio_poll
 *
 * Allocate the pollfd array and mark all slots as inactive.
 */
__attribute__((cold))
int
op_init_netio_poll(void)
{
	int fd;
	int maxconn = op_getmaxconnect();

	pollfd_list.pollfds   = op_malloc((size_t)maxconn * sizeof(struct pollfd));
	pollfd_list.allocated = maxconn;

	for (fd = 0; fd < maxconn; fd++)
		pollfd_list.pollfds[fd].fd = -1;

	pollfd_list.maxindex = 0;
	return 0;
}

/*
 * resize_pollarray
 *
 * Grow the pollfd array if fd exceeds the current allocation.
 * Called rarely — only when a new fd exceeds the current limit.
 */
static __attribute__((cold)) void
resize_pollarray(int fd)
{
	if (__builtin_expect(fd >= pollfd_list.allocated, 0))
	{
		int old_value = pollfd_list.allocated;
		pollfd_list.allocated += 1024;
		pollfd_list.pollfds = op_realloc(pollfd_list.pollfds,
		                                 (size_t)pollfd_list.allocated *
		                                 sizeof(struct pollfd));
		/* Zero-initialise the newly added region */
		memset(&pollfd_list.pollfds[old_value], 0,
		       sizeof(struct pollfd) * 1024);
		for (int x = old_value; x < pollfd_list.allocated; x++)
			pollfd_list.pollfds[x].fd = -1;
	}
}

/* -------------------------------------------------------------------------
 * Interest registration
 * ---------------------------------------------------------------------- */

/*
 * op_setselect_poll
 *
 * Register or deregister read/write interest for F.  Also maintains
 * pollfd_list.maxindex so that op_select_poll only iterates up to the
 * highest active fd.
 */
__attribute__((hot))
void
op_setselect_poll(op_fde_t *restrict F, unsigned int type,
                  PF *handler, void *client_data)
{
	if (__builtin_expect(F == NULL, 0))
		return;

	if (type & OP_SELECT_READ)
	{
		F->read_handler = handler;
		F->read_data    = client_data;
		if (handler != NULL)
			F->pflags |= POLLRDNORM;
		else
			F->pflags &= ~POLLRDNORM;
	}

	if (type & OP_SELECT_WRITE)
	{
		F->write_handler = handler;
		F->write_data    = client_data;
		if (handler != NULL)
			F->pflags |= POLLWRNORM;
		else
			F->pflags &= ~POLLWRNORM;
	}

	resize_pollarray(F->fd);

	if (F->pflags <= 0)
	{
		/* No more interest — deactivate the slot */
		pollfd_list.pollfds[F->fd].events = 0;
		pollfd_list.pollfds[F->fd].fd     = -1;

		/* Shrink maxindex if we just deactivated the highest fd */
		if (F->fd == pollfd_list.maxindex)
		{
			while (pollfd_list.maxindex >= 0 &&
			       pollfd_list.pollfds[pollfd_list.maxindex].fd == -1)
			{
				pollfd_list.maxindex--;
			}
		}
	}
	else
	{
		/* Register or update interest */
		pollfd_list.pollfds[F->fd].events = (short)F->pflags;
		pollfd_list.pollfds[F->fd].fd     = F->fd;
		if (F->fd > pollfd_list.maxindex)
			pollfd_list.maxindex = F->fd;
	}
}

/* -------------------------------------------------------------------------
 * Event dispatch
 * ---------------------------------------------------------------------- */

/*
 * op_select_poll
 *
 * Wait for I/O events via poll(2) then dispatch handlers.
 *
 * After dispatching each handler the fd's remaining interest is reconciled
 * with what the handler left in F->read_handler / F->write_handler.
 * Handlers that cleared their interest do not need to call op_setselect
 * themselves; this loop takes care of it.
 *
 * The "optimise by falling out after num fds" comment from the original code
 * is retained as a reminder: we could track a count of satisfied fds and
 * break early, but that adds branch overhead which rarely pays off in
 * practice.
 */
__attribute__((hot))
int
op_select_poll(long delay)
{
	int num;
	int ci;
	PF *hdl;
	void *data;

	num = poll(pollfd_list.pollfds, (nfds_t)(pollfd_list.maxindex + 1), (int)delay);
	op_set_time();

	if (__builtin_expect(num < 0, 0))
	{
		if (!op_ignore_errno(errno))
			return OP_ERROR;
		return OP_OK;
	}

	if (num == 0)
		return OP_OK;

	/* Iterate only up to the highest registered fd */
	for (ci = 0; ci <= pollfd_list.maxindex; ci++)
	{
		op_fde_t *F;
		struct pollfd *pfd = &pollfd_list.pollfds[ci];
		int revents = pfd->revents;
		int fd      = pfd->fd;

		/* Skip inactive or quiescent slots quickly */
		if (__builtin_expect((revents == 0) | (fd == -1), 1))
			continue;

		F = op_find_fd(fd);
		if (__builtin_expect(F == NULL, 0))
			continue;

		if (revents & (POLLRDNORM | POLLIN | POLLHUP | POLLERR))
		{
			hdl  = F->read_handler;
			data = F->read_data;
			F->read_handler = NULL;
			F->read_data    = NULL;
			if (__builtin_expect(hdl != NULL, 1))
				hdl(F, data);
		}

		if (IsFDOpen(F) &&
		    (revents & (POLLWRNORM | POLLOUT | POLLHUP | POLLERR)))
		{
			hdl  = F->write_handler;
			data = F->write_data;
			F->write_handler = NULL;
			F->write_data    = NULL;
			if (__builtin_expect(hdl != NULL, 1))
				hdl(F, data);
		}

		/*
		 * Sync the pollfd entry with what the handlers left behind.
		 * Calling op_setselect_poll here avoids requiring every handler
		 * to explicitly deregister when it decides not to reschedule.
		 */
		if (F->read_handler == NULL)
			op_setselect_poll(F, OP_SELECT_READ, NULL, NULL);
		if (F->write_handler == NULL)
			op_setselect_poll(F, OP_SELECT_WRITE, NULL, NULL);
	}

	return OP_OK;
}

#else /* poll not supported */

__attribute__((cold))
int
op_init_netio_poll(void)
{
	errno = ENOSYS;
	return -1;
}

__attribute__((cold))
void
op_setselect_poll(op_fde_t *F __attribute__((unused)),
                  unsigned int type __attribute__((unused)),
                  PF *handler __attribute__((unused)),
                  void *client_data __attribute__((unused)))
{
	errno = ENOSYS;
}

__attribute__((cold))
int
op_select_poll(long delay __attribute__((unused)))
{
	errno = ENOSYS;
	return -1;
}

__attribute__((cold))
int
op_setup_fd_poll(op_fde_t *F __attribute__((unused)))
{
	errno = ENOSYS;
	return -1;
}

#endif /* HAVE_POLL */
