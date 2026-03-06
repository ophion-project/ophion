/*
 *  libop: ophion support library.
 *  epoll.c: Linux epoll compatible network routines.
 *
 *  Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 *  Copyright (C) 1996-2002 Hybrid Development Team
 *  Copyright (C) 2001 Adrian Chadd <adrian@creative.net.au>
 *  Copyright (C) 2002-2005 ircd-ratbox development team
 *  Copyright (C) 2002 Aaron Sethman <androsyn@ratbox.org>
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

#define _GNU_SOURCE 1

#include <libop_config.h>
#include <op_lib.h>
#include <commio-int.h>
#include <event-int.h>

#if defined(HAVE_EPOLL_CTL)
#define USING_EPOLL
#include <fcntl.h>
#include <sys/epoll.h>

#if defined(HAVE_SIGNALFD)
#include <signal.h>
#include <sys/signalfd.h>
#include <sys/uio.h>
#define EPOLL_SCHED_EVENT 1
#endif

#if defined(HAVE_TIMERFD_CREATE)
#include <sys/timerfd.h>
#endif

/*
 * Batch 128 events per epoll_wait() call.  This is enough to drain a burst
 * of activity on any realistic IRCd workload while keeping the event array
 * small enough to fit in L1 cache (128 * 12 bytes = 1536 bytes on 64-bit).
 */
#define EPOLL_MAX_EVENTS 128

#define RTSIGNAL SIGRTMIN

struct epoll_info
{
	int ep;
	struct epoll_event *pfd;
	int pfd_size;
};

static struct epoll_info *ep_info;
static int can_do_event;
static int can_do_timerfd;

/* -------------------------------------------------------------------------
 * Initialisation
 * ---------------------------------------------------------------------- */

/*
 * op_init_netio_epoll
 *
 * Create the epoll instance and allocate the event buffer.
 */
__attribute__((cold))
int
op_init_netio_epoll(void)
{
	can_do_event   = 0;
	can_do_timerfd = 0;

	ep_info           = op_malloc(sizeof(struct epoll_info));
	ep_info->pfd_size = EPOLL_MAX_EVENTS;

	/*
	 * epoll_create1(EPOLL_CLOEXEC) sets O_CLOEXEC atomically on kernels
	 * >= 2.6.27.  Fall back to the two-step create+fcntl on older kernels.
	 */
#ifdef EPOLL_CLOEXEC
	ep_info->ep = epoll_create1(EPOLL_CLOEXEC);
	if (__builtin_expect(ep_info->ep < 0, 0))
		ep_info->ep = epoll_create(EPOLL_MAX_EVENTS);
#else
	ep_info->ep = epoll_create(EPOLL_MAX_EVENTS);
#endif

	if (__builtin_expect(ep_info->ep < 0, 0))
		return -1;

	op_open(ep_info->ep, OP_FD_UNKNOWN, "epoll file descriptor");
	ep_info->pfd = op_malloc(sizeof(struct epoll_event) * (size_t)ep_info->pfd_size);

	return 0;
}

__attribute__((cold))
int
op_setup_fd_epoll(op_fde_t *F __attribute__((unused)))
{
	return 0;
}

/* -------------------------------------------------------------------------
 * Interest registration
 * ---------------------------------------------------------------------- */

/*
 * op_setselect_epoll
 *
 * Register or modify epoll interest for F.
 *
 * We use EPOLLET (edge-triggered) on all registrations so that epoll_wait
 * only wakes us once per edge.  Handlers are responsible for draining the
 * fd completely.  EPOLLRDHUP is added alongside EPOLLIN so that a peer's
 * TCP FIN wakes a read handler without requiring a read() returning 0.
 *
 * Unnecessary epoll_ctl calls are suppressed: if the computed interest mask
 * has not changed relative to what is already registered (F->pflags before
 * the update) we return immediately.
 */
__attribute__((hot))
void
op_setselect_epoll(op_fde_t *restrict F, unsigned int type,
                   PF *handler, void *client_data)
{
	struct epoll_event ep_event;
	int old_flags = F->pflags;
	int op = -1;

	lop_assert(IsFDOpen(F));

	if (type & OP_SELECT_READ)
	{
		if (handler != NULL)
			F->pflags |= EPOLLIN;
		else
			F->pflags &= ~EPOLLIN;
		F->read_handler = handler;
		F->read_data    = client_data;
	}

	if (type & OP_SELECT_WRITE)
	{
		if (handler != NULL)
			F->pflags |= EPOLLOUT;
		else
			F->pflags &= ~EPOLLOUT;
		F->write_handler = handler;
		F->write_data    = client_data;
	}

	/* No change and nothing to do */
	if (old_flags == 0 && F->pflags == 0)
		return;
	else if (F->pflags <= 0)
		op = EPOLL_CTL_DEL;
	else if (old_flags == 0 && F->pflags > 0)
		op = EPOLL_CTL_ADD;
	else if (F->pflags != old_flags)
		op = EPOLL_CTL_MOD;

	/* Flags identical to what is already registered — skip the syscall */
	if (op == -1)
		return;

	ep_event.events  = (uint32_t)F->pflags;
	ep_event.data.ptr = F;

	/*
	 * Edge-triggered mode: handlers must drain fds completely.
	 * EPOLLRDHUP: detect peer close without an extra read().
	 */
	if (op == EPOLL_CTL_ADD || op == EPOLL_CTL_MOD)
		ep_event.events |= EPOLLET;
#ifdef EPOLLRDHUP
	if (ep_event.events & EPOLLIN)
		ep_event.events |= EPOLLRDHUP;
#endif

	if (__builtin_expect(epoll_ctl(ep_info->ep, op, F->fd, &ep_event) != 0, 0))
	{
		if (op == EPOLL_CTL_ADD && errno == EEXIST)
		{
			/* Out of sync — retry as MOD */
			if (epoll_ctl(ep_info->ep, EPOLL_CTL_MOD, F->fd, &ep_event) != 0)
				op_lib_log("op_setselect_epoll(): epoll_ctl MOD retry failed: %s",
				           strerror(errno));
		}
		else if ((op == EPOLL_CTL_MOD || op == EPOLL_CTL_DEL) && errno == ENOENT)
		{
			/* Out of sync — for MOD, fall back to ADD */
			if (op == EPOLL_CTL_MOD)
			{
				if (epoll_ctl(ep_info->ep, EPOLL_CTL_ADD, F->fd, &ep_event) != 0)
					op_lib_log("op_setselect_epoll(): epoll_ctl ADD retry failed: %s",
					           strerror(errno));
			}
		}
		else
		{
			op_lib_log("op_setselect_epoll(): epoll_ctl failed: %s",
			           strerror(errno));
		}
	}
}

/* -------------------------------------------------------------------------
 * Event dispatch
 * ---------------------------------------------------------------------- */

/*
 * op_select_epoll
 *
 * Wait for I/O events (up to EPOLL_MAX_EVENTS at a time) and dispatch them.
 *
 * After calling each read/write handler the fd's remaining interest is
 * re-evaluated.  If a handler left no further interest (both handlers NULL)
 * the fd is removed from epoll; if the interest changed it is updated.
 * This keeps F->pflags consistent without requiring every handler to call
 * op_setselect explicitly.
 */
__attribute__((hot))
int
op_select_epoll(long delay)
{
	int num;
	int o_errno;

	num = epoll_wait(ep_info->ep, ep_info->pfd, ep_info->pfd_size, (int)delay);

	/* Save errno before op_set_time() can clobber it */
	o_errno = errno;
	op_set_time();
	errno = o_errno;

	if (__builtin_expect(num < 0 && !op_ignore_errno(o_errno), 0))
		return OP_ERROR;

	if (num <= 0)
		return OP_OK;

	for (int i = 0; i < num; i++)
	{
		struct epoll_event ep_event;
		PF *hdl;
		void *data;
		int flags, op;

		op_fde_t *F = (op_fde_t *)ep_info->pfd[i].data.ptr;

		/* Prefetch next event's FDE to overlap cache miss with handler */
		if (__builtin_expect(i + 1 < num, 1))
			__builtin_prefetch(ep_info->pfd[i + 1].data.ptr, 0, 1);

		if (ep_info->pfd[i].events & (EPOLLIN | EPOLLHUP | EPOLLERR
#ifdef EPOLLRDHUP
		                               | EPOLLRDHUP
#endif
		                               ))
		{
			hdl  = F->read_handler;
			data = F->read_data;
			F->read_handler = NULL;
			F->read_data    = NULL;
			if (__builtin_expect(hdl != NULL, 1))
				hdl(F, data);
		}

		if (!IsFDOpen(F))
			continue;

		if (ep_info->pfd[i].events & (EPOLLOUT | EPOLLHUP | EPOLLERR))
		{
			hdl  = F->write_handler;
			data = F->write_data;
			F->write_handler = NULL;
			F->write_data    = NULL;
			if (__builtin_expect(hdl != NULL, 1))
				hdl(F, data);
		}

		if (!IsFDOpen(F))
			continue;

		/* Reconcile epoll interest with what handlers left behind */
		flags = 0;
		if (F->read_handler  != NULL) flags |= EPOLLIN;
		if (F->write_handler != NULL) flags |= EPOLLOUT;

		/* Only issue an epoll_ctl if something actually changed.
		 * F->pflags was cleared by the handler path above, so we
		 * compare against the newly-computed flags. */
		if (flags != F->pflags)
		{
			if (flags == 0)
				op = EPOLL_CTL_DEL;
			else
				op = EPOLL_CTL_MOD;

			F->pflags          = flags;
			ep_event.events    = (uint32_t)flags;
			ep_event.data.ptr  = F;

			if (op == EPOLL_CTL_MOD)
			{
				ep_event.events |= EPOLLET;
#ifdef EPOLLRDHUP
				if (ep_event.events & EPOLLIN)
					ep_event.events |= EPOLLRDHUP;
#endif
			}

			if (__builtin_expect(
			        epoll_ctl(ep_info->ep, op, F->fd, &ep_event) != 0, 0))
			{
				op_lib_log("op_select_epoll(): epoll_ctl failed: %s",
				           strerror(errno));
			}
		}
	}
	return OP_OK;
}

/* -------------------------------------------------------------------------
 * Timer / event scheduling (signalfd + timerfd backends)
 * ---------------------------------------------------------------------- */

#ifdef EPOLL_SCHED_EVENT

__attribute__((cold))
int
op_epoll_supports_event(void)
{
	struct stat st;
	int fd;

	if (can_do_event == 1)
		return 1;
	if (can_do_event == -1)
		return 0;

	/* OpenVZ has a broken timerfd implementation */
	if (stat("/proc/user_beancounters", &st) == 0)
	{
		can_do_event = -1;
		return 0;
	}

#ifdef HAVE_TIMERFD_CREATE
	fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
	if (fd >= 0)
	{
		close(fd);
		can_do_event   = 1;
		can_do_timerfd = 1;
		return 1;
	}
	/* Try without flags for older kernels */
	if ((fd = timerfd_create(CLOCK_REALTIME, 0)) >= 0)
	{
		close(fd);
		can_do_event   = 1;
		can_do_timerfd = 1;
		return 1;
	}
#endif /* HAVE_TIMERFD_CREATE */

	/* Fall back to POSIX timer + signalfd */
	{
		timer_t timer;
		struct sigevent ev;
		sigset_t set;

		ev.sigev_signo  = SIGVTALRM;
		ev.sigev_notify = SIGEV_SIGNAL;
		if (timer_create(CLOCK_REALTIME, &ev, &timer) != 0)
		{
			can_do_event = -1;
			return 0;
		}
		timer_delete(timer);

		sigemptyset(&set);
		fd = signalfd(-1, &set, 0);
		if (fd < 0)
		{
			can_do_event = -1;
			return 0;
		}
		close(fd);
		can_do_event = 1;
		return 1;
	}
}

/* Workaround for glibc header bug on 32-bit systems. */
struct our_signalfd_siginfo
{
	uint32_t signo;
	int32_t  err;
	int32_t  code;
	uint32_t pid;
	uint32_t uid;
	int32_t  fd;
	uint32_t tid;
	uint32_t band;
	uint32_t overrun;
	uint32_t trapno;
	int32_t  status;
	int32_t  svint;
	uint64_t svptr;
	uint64_t utime;
	uint64_t stime;
	uint64_t addr;
	uint8_t  pad[48];
};

#define SIGFDIOV_COUNT 16

/*
 * signalfd_handler
 *
 * Read pending POSIX timer signals from the signalfd.  Each signal carries
 * the ev_entry pointer in siginfo.svptr; dispatch it via op_run_one_event.
 */
static __attribute__((hot)) void
signalfd_handler(op_fde_t *restrict F, void *data __attribute__((unused)))
{
	static struct our_signalfd_siginfo fdsig[SIGFDIOV_COUNT];
	static struct iovec iov[SIGFDIOV_COUNT];
	int ret, x;

	for (x = 0; x < SIGFDIOV_COUNT; x++)
	{
		iov[x].iov_base = &fdsig[x];
		iov[x].iov_len  = sizeof(struct our_signalfd_siginfo);
	}

	for (;;)
	{
		ret = (int)readv(op_get_fd(F), iov, SIGFDIOV_COUNT);

		if (ret == 0 || (ret < 0 && !op_ignore_errno(errno)))
		{
			op_close(F);
			op_epoll_init_event();
			return;
		}

		if (ret < 0)
		{
			op_setselect(F, OP_SELECT_READ, signalfd_handler, NULL);
			return;
		}

		int count = ret / (int)sizeof(struct our_signalfd_siginfo);
		for (x = 0; x < count; x++)
		{
			struct ev_entry *ev;
#if __WORDSIZE == 32 && defined(__sparc__)
			uint32_t *q = (uint32_t *)&fdsig[x].svptr;
			ev = (struct ev_entry *)q[0];
#else
			ev = (struct ev_entry *)(uintptr_t)(fdsig[x].svptr);
#endif
			if (__builtin_expect(ev == NULL, 0))
				continue;
			op_run_one_event(ev);
		}
	}
}

__attribute__((cold))
void
op_epoll_init_event(void)
{
	op_epoll_supports_event();

	if (!can_do_timerfd)
	{
		sigset_t ss;
		op_fde_t *F;
		int sfd;

		sigemptyset(&ss);
		sigaddset(&ss, RTSIGNAL);
		sigprocmask(SIG_BLOCK, &ss, NULL);

		sigemptyset(&ss);
		sigaddset(&ss, RTSIGNAL);
		sfd = signalfd(-1, &ss, 0);
		if (__builtin_expect(sfd == -1, 0))
		{
			can_do_event = -1;
			return;
		}

		F = op_open(sfd, OP_FD_UNKNOWN, "signalfd");
		op_set_nb(F);
		signalfd_handler(F, NULL);
	}
}

static __attribute__((cold)) int
op_epoll_sched_event_signalfd(struct ev_entry *restrict event, int when)
{
	timer_t *id;
	struct sigevent ev;
	struct itimerspec ts;

	event->comm_ptr = op_malloc(sizeof(timer_t));
	id = event->comm_ptr;

	memset(&ev, 0, sizeof(ev));
	ev.sigev_notify         = SIGEV_SIGNAL;
	ev.sigev_signo          = RTSIGNAL;
	ev.sigev_value.sival_ptr = event;

	if (__builtin_expect(timer_create(CLOCK_REALTIME, &ev, id) < 0, 0))
	{
		op_lib_log("timer_create: %s", strerror(errno));
		op_free(event->comm_ptr);
		event->comm_ptr = NULL;
		return 0;
	}

	memset(&ts, 0, sizeof(ts));
	ts.it_value.tv_sec = when;
	if (event->frequency != 0)
		ts.it_interval = ts.it_value;

	if (__builtin_expect(timer_settime(*id, 0, &ts, NULL) < 0, 0))
	{
		op_lib_log("timer_settime: %s", strerror(errno));
		timer_delete(*id);
		op_free(event->comm_ptr);
		event->comm_ptr = NULL;
		return 0;
	}
	return 1;
}

#ifdef HAVE_TIMERFD_CREATE

/*
 * op_read_timerfd
 *
 * Called by the epoll dispatch when a timerfd fires.  Reads the expiry count
 * (to reset the fd's readability), then dispatches the associated event.
 */
static __attribute__((hot)) void
op_read_timerfd(op_fde_t *restrict F, void *data)
{
	struct ev_entry *event = (struct ev_entry *)data;
	int retlen;
	uint64_t count;

	if (__builtin_expect(event == NULL, 0))
	{
		op_close(F);
		return;
	}

	retlen = (int)op_read(F, &count, sizeof(count));

	if (retlen == 0 || (retlen < 0 && !op_ignore_errno(errno)))
	{
		op_close(F);
		op_lib_log("op_read_timerfd: timerfd[%s] closed on error: %s",
		           event->name, strerror(errno));
		return;
	}

	/* Re-arm read interest before dispatching (edge-triggered mode) */
	op_setselect(F, OP_SELECT_READ, op_read_timerfd, event);
	op_run_one_event(event);
}

static __attribute__((cold)) int
op_epoll_sched_event_timerfd(struct ev_entry *restrict event, int when)
{
	struct itimerspec ts;
	static char buf[FD_DESC_SZ + 8];
	int fd;
	op_fde_t *F;

	/* Prefer CLOCK_MONOTONIC for precision; it is unaffected by wall-clock
	 * adjustments.  Use TFD_NONBLOCK + TFD_CLOEXEC where available. */
#if defined(TFD_NONBLOCK) && defined(TFD_CLOEXEC)
	fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
	if (fd < 0)
		fd = timerfd_create(CLOCK_REALTIME, 0);
#else
	fd = timerfd_create(CLOCK_REALTIME, 0);
#endif

	if (__builtin_expect(fd < 0, 0))
	{
		op_lib_log("timerfd_create: %s", strerror(errno));
		return 0;
	}

	memset(&ts, 0, sizeof(ts));
	ts.it_value.tv_sec = when;
	if (event->frequency != 0)
		ts.it_interval = ts.it_value;

	if (__builtin_expect(timerfd_settime(fd, 0, &ts, NULL) < 0, 0))
	{
		op_lib_log("timerfd_settime: %s", strerror(errno));
		close(fd);
		return 0;
	}

	snprintf(buf, sizeof(buf), "timerfd: %s", event->name);
	F = op_open(fd, OP_FD_UNKNOWN, buf);
	op_set_nb(F);
	event->comm_ptr = F;
	op_setselect(F, OP_SELECT_READ, op_read_timerfd, event);
	return 1;
}

#endif /* HAVE_TIMERFD_CREATE */

__attribute__((cold))
int
op_epoll_sched_event(struct ev_entry *restrict event, int when)
{
#ifdef HAVE_TIMERFD_CREATE
	if (can_do_timerfd)
		return op_epoll_sched_event_timerfd(event, when);
#endif
	return op_epoll_sched_event_signalfd(event, when);
}

__attribute__((cold))
void
op_epoll_unsched_event(struct ev_entry *restrict event)
{
#ifdef HAVE_TIMERFD_CREATE
	if (can_do_timerfd)
	{
		if (__builtin_expect(event->comm_ptr != NULL, 1))
		{
			op_close((op_fde_t *)event->comm_ptr);
			event->comm_ptr = NULL;
		}
		return;
	}
#endif
	/* Guard against double-unschedule or a scheduling failure that left
	 * comm_ptr NULL. */
	if (__builtin_expect(event->comm_ptr == NULL, 0))
		return;

	timer_delete(*((timer_t *)event->comm_ptr));
	op_free(event->comm_ptr);
	event->comm_ptr = NULL;
}

#endif /* EPOLL_SCHED_EVENT */

#else /* epoll not supported */

__attribute__((cold))
int
op_init_netio_epoll(void)
{
	return -1;
}

__attribute__((cold))
void
op_setselect_epoll(op_fde_t *F __attribute__((unused)),
                   unsigned int type __attribute__((unused)),
                   PF *handler __attribute__((unused)),
                   void *client_data __attribute__((unused)))
{
	errno = ENOSYS;
}

__attribute__((cold))
int
op_select_epoll(long delay __attribute__((unused)))
{
	errno = ENOSYS;
	return -1;
}

__attribute__((cold))
int
op_setup_fd_epoll(op_fde_t *F __attribute__((unused)))
{
	errno = ENOSYS;
	return -1;
}

#endif /* HAVE_EPOLL_CTL */

/* -------------------------------------------------------------------------
 * Stub implementations for when epoll or EPOLL_SCHED_EVENT is absent
 * ---------------------------------------------------------------------- */

#if !defined(USING_EPOLL) || !defined(EPOLL_SCHED_EVENT)

__attribute__((cold))
void
op_epoll_init_event(void)
{
	return;
}

__attribute__((cold))
int
op_epoll_sched_event(struct ev_entry *event __attribute__((unused)),
                     int when __attribute__((unused)))
{
	errno = ENOSYS;
	return -1;
}

__attribute__((cold))
void
op_epoll_unsched_event(struct ev_entry *event __attribute__((unused)))
{
	return;
}

__attribute__((cold))
int
op_epoll_supports_event(void)
{
	errno = ENOSYS;
	return 0;
}

#endif /* !USING_EPOLL || !EPOLL_SCHED_EVENT */
