/*
 * ophion: a slightly less ancient ircd.
 * io_uring.c: Linux io_uring POLL_ADD event backend.
 *
 * Uses io_uring's IORING_OP_POLL_ADD in oneshot mode as a drop-in
 * replacement for epoll.  Each op_fde_t with read or write interest gets
 * a POLL_ADD submission; the CQE fires, the handler is dispatched, and
 * the fd is re-armed if interest still exists after dispatch.
 *
 * Event scheduling (timers, signals) piggybacks on epoll's timerfd/
 * signalfd infrastructure — timerfd is just another pollable fd.
 *
 * Copyright (C) 2026 ophion development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#define _GNU_SOURCE 1

#include <libop_config.h>
#include <op_lib.h>
#include <commio-int.h>
#include <event-int.h>

#if defined(HAVE_LIBURING)
#define USING_URING

#include <liburing.h>
#include <poll.h>

/* URING_F_PENDING: set in F->pflags when a POLL_ADD sqe is in-flight. */
#define URING_F_PENDING  (1U << 16)

/* Ring depth — must be power-of-two.  4096 covers max IRC connections easily. */
#define URING_RING_DEPTH 4096

static struct io_uring uring;

int
op_init_netio_uring(void)
{
	if (io_uring_queue_init(URING_RING_DEPTH, &uring, 0) < 0)
		return -1;
	return 0;
}

/* Submit a POLL_ADD for F if it has any read/write interest.
 *
 * user_data layout: upper 32 bits = fd number, lower 32 bits = uring_gen.
 * The generation is incremented on every submission so that a CQE arriving
 * after the op_fde_t has been freed and its memory reused for a different
 * client (same fd number, same address) can be recognised and discarded in
 * op_select_uring. */
static void
op_arm_uring(op_fde_t *F)
{
	if (F->read_handler == NULL && F->write_handler == NULL)
		return;

	unsigned int mask = 0;
	if (F->read_handler)
		mask |= POLLIN;
	if (F->write_handler)
		mask |= POLLOUT;

	struct io_uring_sqe *sqe = io_uring_get_sqe(&uring);
	if (sqe == NULL)
	{
		/* SQ ring full; flush and retry once. */
		io_uring_submit(&uring);
		sqe = io_uring_get_sqe(&uring);
		if (sqe == NULL)
			return;
	}

	io_uring_prep_poll_add(sqe, F->fd, mask);
	F->uring_gen++;
	io_uring_sqe_set_data64(sqe,
	    ((uint64_t)(uint32_t)F->fd << 32) | (uint64_t)F->uring_gen);
	F->pflags |= URING_F_PENDING;
}

void
op_setselect_uring(op_fde_t *F, unsigned int type, PF *handler,
                   void *client_data)
{
	if (type & OP_SELECT_READ)
	{
		F->read_handler = handler;
		F->read_data    = client_data;
	}
	if (type & OP_SELECT_WRITE)
	{
		F->write_handler = handler;
		F->write_data    = client_data;
	}

	/* Arm a new poll only if nothing is outstanding.  If a poll is already
	 * in-flight, the CQE will arrive soon and re-arm with updated interest. */
	if (!(F->pflags & URING_F_PENDING))
		op_arm_uring(F);
}

int
op_select_uring(long delay)
{
	struct io_uring_cqe  *cqe;
	struct __kernel_timespec ts;
	unsigned int          head;
	unsigned int          count = 0;

	io_uring_submit(&uring);

	/* Wait for the first CQE (with optional timeout). */
	if (delay >= 0)
	{
		ts.tv_sec  =  delay / 1000;
		ts.tv_nsec = (delay % 1000) * 1000000L;
		io_uring_wait_cqe_timeout(&uring, &cqe, &ts);
	}
	else
	{
		io_uring_wait_cqe(&uring, &cqe);
	}

	/* Update the cached clock, matching what every other backend does. */
	int o_errno = errno;
	op_set_time();
	errno = o_errno;

	/* Drain all available CQEs. */
	io_uring_for_each_cqe(&uring, head, cqe)
	{
		/* Decode the (fd, generation) tag stored by op_arm_uring. */
		uint64_t tag     = io_uring_cqe_get_data64(cqe);
		int      cqe_fd  = (int)(uint32_t)(tag >> 32);
		uint32_t cqe_gen = (uint32_t)tag;
		count++;

		/* Look up the fd by number, not by raw pointer.  If the fd was
		 * closed and its op_fde_t freed (possibly reallocated for a new
		 * client at the same address), op_find_fd returns the current
		 * owner of that fd.  The generation check then rejects any CQE
		 * whose generation predates the current arm cycle. */
		op_fde_t *F = op_find_fd(cqe_fd);
		if (F == NULL || !IsFDOpen(F) || F->uring_gen != cqe_gen)
			continue;

		F->pflags &= ~URING_F_PENDING;

		int res = cqe->res;

		/* On error or hangup, fire both handlers if present. */
		if (res < 0 || (res & (POLLHUP | POLLERR | POLLNVAL)))
		{
			if (F->read_handler != NULL)
			{
				PF   *h = F->read_handler;
				void *d = F->read_data;
				F->read_handler = NULL;
				F->read_data    = NULL;
				h(F, d);
			}
			if (IsFDOpen(F) && F->write_handler != NULL)
			{
				PF   *h = F->write_handler;
				void *d = F->write_data;
				F->write_handler = NULL;
				F->write_data    = NULL;
				h(F, d);
			}
		}
		else
		{
			if ((res & POLLIN) && F->read_handler != NULL)
			{
				PF   *h = F->read_handler;
				void *d = F->read_data;
				F->read_handler = NULL;
				F->read_data    = NULL;
				h(F, d);
			}
			if (IsFDOpen(F) && (res & POLLOUT) && F->write_handler != NULL)
			{
				PF   *h = F->write_handler;
				void *d = F->write_data;
				F->write_handler = NULL;
				F->write_data    = NULL;
				h(F, d);
			}
		}

		/* Re-arm if the handler(s) registered new interest. */
		if (IsFDOpen(F) && !(F->pflags & URING_F_PENDING))
			op_arm_uring(F);
	}

	io_uring_cq_advance(&uring, count);
	return 0;
}

int
op_setup_fd_uring(op_fde_t *F __attribute__((unused)))
{
	return 0;
}

/* Event scheduling delegates to epoll's timerfd/signalfd path.
 * On Linux, timerfd is just another file descriptor — io_uring polls it
 * the same way it polls any other fd. */
void
op_uring_init_event(void)
{
	op_epoll_init_event();
}

int
op_uring_sched_event(struct ev_entry *event, int when)
{
	return op_epoll_sched_event(event, when);
}

void
op_uring_unsched_event(struct ev_entry *event)
{
	op_epoll_unsched_event(event);
}

int
op_uring_supports_event(void)
{
	return op_epoll_supports_event();
}

#else  /* !HAVE_LIBURING */

int  op_init_netio_uring(void) { return -1; }
void op_setselect_uring(op_fde_t *F __attribute__((unused)),
                        unsigned int type __attribute__((unused)),
                        PF *handler __attribute__((unused)),
                        void *client_data __attribute__((unused))) {}
int  op_select_uring(long delay __attribute__((unused))) { return -1; }
int  op_setup_fd_uring(op_fde_t *F __attribute__((unused))) { return 0; }
void op_uring_init_event(void) {}
int  op_uring_sched_event(struct ev_entry *event __attribute__((unused)),
                          int when __attribute__((unused))) { return 0; }
void op_uring_unsched_event(struct ev_entry *event __attribute__((unused))) {}
int  op_uring_supports_event(void) { return 0; }

#endif /* HAVE_LIBURING */
