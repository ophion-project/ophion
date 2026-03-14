/*
 *  libop: ophion support library.
 *  event.c: Event functions.
 *
 *  Copyright (C) 1998-2000 Regents of the University of California
 *  Copyright (C) 2001-2002 Hybrid Development Team
 *  Copyright (C) 2002-2005 ircd-ratbox development team
 *
 *  Code borrowed from the squid web cache by Adrian Chadd.
 *  Original header:
 *
 *  DEBUG: section 41   Event Processing
 *  AUTHOR: Henrik Nordstrom
 *
 *  SQUID Internet Object Cache  http://squid.nlanr.net/Squid/
 *  ----------------------------------------------------------
 *
 *  Squid is the result of efforts by numerous individuals from the
 *  Internet community.  Development is led by Duane Wessels of the
 *  National Laboratory for Applied Network Research and funded by the
 *  National Science Foundation.  Squid is Copyrighted (C) 1998 by
 *  the Regents of the University of California.  Please see the
 *  COPYRIGHT file for full details.  Squid incorporates software
 *  developed and/or copyrighted by other sources.  Please see the
 *  CREDITS file for full details.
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
#include <event-int.h>

#define EV_NAME_LEN 33

static char last_event_ran[EV_NAME_LEN];
static op_dlink_list event_list;

/* Earliest scheduled event time; -1 means no events */
static time_t event_time_min = -1;

/*
 * op_event_find
 *
 * Find an event entry by function pointer and argument.
 */
static struct ev_entry *
op_event_find(EVH *func, const void *arg)
{
	op_dlink_node *ptr;
	struct ev_entry *ev;

	OP_DLINK_FOREACH(ptr, event_list.head)
	{
		ev = ptr->data;
		if (ev->func == func && ev->arg == arg)
			return ev;
	}
	return NULL;
}

/*
 * op_event_add_common
 *
 * Internal: allocate an ev_entry, wire up the fields and push it onto the
 * event list.  Also notifies the I/O backend if it supports native timers.
 */
static __attribute__((cold)) struct ev_entry *
op_event_add_common(const char *name, EVH *func, void *arg,
                    time_t when, time_t frequency)
{
	struct ev_entry *ev = op_malloc(sizeof(struct ev_entry));

	ev->func      = func;
	ev->name      = op_strndup(name, EV_NAME_LEN);
	ev->arg       = arg;
	ev->when      = op_current_time() + when;
	ev->next      = when;
	ev->frequency = frequency;
	ev->dead      = 0;

	if (__builtin_expect((ev->when < event_time_min) | (event_time_min == -1), 0))
		event_time_min = ev->when;

	op_dlinkAdd(ev, &ev->node, &event_list);
	op_io_sched_event(ev, (int)when);
	return ev;
}

/*
 * op_event_add
 *
 * Schedule func(arg) to be called every 'when' seconds.
 */
__attribute__((cold))
struct ev_entry *
op_event_add(const char *name, EVH *func, void *arg, time_t when)
{
	if (op_unlikely(when <= 0))
	{
		op_lib_log("op_event_add: tried to schedule %s event with a delay of "
		           "%d seconds", name, (int)when);
		when = 1;
	}
	return op_event_add_common(name, func, arg, when, when);
}

/*
 * op_event_addonce
 *
 * Schedule func(arg) to be called once, after 'when' seconds.
 */
__attribute__((cold))
struct ev_entry *
op_event_addonce(const char *name, EVH *func, void *arg, time_t when)
{
	if (op_unlikely(when <= 0))
	{
		op_lib_log("op_event_addonce: tried to schedule %s event to run in "
		           "%d seconds", name, (int)when);
		when = 1;
	}
	return op_event_add_common(name, func, arg, when, 0);
}

/*
 * op_event_delete
 *
 * Mark an event for deletion and unschedule it from the I/O backend.
 */
__attribute__((cold))
void
op_event_delete(struct ev_entry *ev)
{
	if (__builtin_expect(ev == NULL, 0))
		return;

	ev->dead = 1;
	op_io_unsched_event(ev);
}

/*
 * op_event_find_delete
 *
 * Find and delete the first event matching func+arg.
 */
__attribute__((cold))
void
op_event_find_delete(EVH *func, void *arg)
{
	op_event_delete(op_event_find(func, arg));
}

/*
 * op_event_frequency
 *
 * Compute the effective next-fire delay.  A negative frequency means
 * apply jitter: the delay is randomised in the range [2/3 * |f|, 4/3 * |f|].
 */
static inline time_t
op_event_frequency(time_t frequency)
{
	if (__builtin_expect(frequency < 0, 0))
	{
		const time_t two_third = (2 * labs(frequency)) / 3;
		frequency = two_third + ((time_t)(arc4random() % 1000u) * two_third) / 1000;
	}
	return frequency;
}

/*
 * op_event_addish
 *
 * Schedule func(arg) at approximately delta_ish seconds (+/- 1/3).
 */
__attribute__((cold))
struct ev_entry *
op_event_addish(const char *name, EVH *func, void *arg, time_t delta_ish)
{
	delta_ish = labs(delta_ish);
	if (delta_ish >= 3)
		delta_ish = -delta_ish;
	return op_event_add_common(name, func, arg,
	                           op_event_frequency(delta_ish), delta_ish);
}

/*
 * op_run_one_event
 *
 * Execute ev immediately.  If it is a one-shot event, delete it.
 * Otherwise reschedule it.
 */
__attribute__((hot))
void
op_run_one_event(struct ev_entry *ev)
{
	op_strlcpy(last_event_ran, ev->name, sizeof(last_event_ran));
	ev->func(ev->arg);

	if (!ev->frequency)
	{
		op_event_delete(ev);
		return;
	}

	ev->when = op_current_time() + op_event_frequency(ev->frequency);
	if (__builtin_expect((ev->when < event_time_min) | (event_time_min == -1), 0))
		event_time_min = ev->when;
}

/*
 * op_event_run
 *
 * Poll-based event dispatch — only used when the I/O backend does not
 * support native timer delivery (e.g. plain poll(2) without timerfd).
 */
__attribute__((hot))
void
op_event_run(void)
{
	op_dlink_node *ptr, *next;
	struct ev_entry *ev;

	if (op_io_supports_event())
		return;

	event_time_min = -1;

	OP_DLINK_FOREACH_SAFE(ptr, next, event_list.head)
	{
		ev = ptr->data;

		if (__builtin_expect(ev->dead, 0))
		{
			op_dlinkDelete(&ev->node, &event_list);
			op_free(ev->name);
			op_free(ev);
			continue;
		}

		if (ev->when > op_current_time())
		{
			if ((ev->when < event_time_min) | (event_time_min == -1))
				event_time_min = ev->when;
			continue;
		}

		op_strlcpy(last_event_ran, ev->name, sizeof(last_event_ran));
		ev->func(ev->arg);

		if (ev->frequency)
		{
			ev->when = op_current_time() + op_event_frequency(ev->frequency);
			if ((ev->when < event_time_min) | (event_time_min == -1))
				event_time_min = ev->when;
		}
		else
		{
			op_dlinkDelete(&ev->node, &event_list);
			op_free(ev->name);
			op_free(ev);
		}
	}
}

/*
 * op_event_io_register_all
 *
 * Re-register all pending events with the I/O backend.  Called after a
 * backend reinitialisation (e.g. signalfd re-setup).
 */
__attribute__((cold))
void
op_event_io_register_all(void)
{
	op_dlink_node *ptr;
	struct ev_entry *ev;

	if (!op_io_supports_event())
		return;

	OP_DLINK_FOREACH(ptr, event_list.head)
	{
		ev = ptr->data;
		time_t remaining = ev->when - op_current_time();
		op_io_sched_event(ev, (int)(remaining > 0 ? remaining : 0));
	}
}

/*
 * op_event_init
 *
 * Initialise the event subsystem.
 */
__attribute__((cold))
void
op_event_init(void)
{
	op_strlcpy(last_event_ran, "NONE", sizeof(last_event_ran));
}

/*
 * op_dump_events
 *
 * Iterate all events, passing a formatted string for each to func/ptr.
 * Used by the stats subsystem.
 */
__attribute__((cold))
void
op_dump_events(void (*func)(char *, void *), void *ptr)
{
	char buf[512];
	int len = (int)sizeof(buf);
	op_dlink_node *dptr;
	struct ev_entry *ev;

	snprintf(buf, (size_t)len, "Last event to run: %s", last_event_ran);
	func(buf, ptr);

	op_strlcpy(buf, "Operation                    Next Execution", (size_t)len);
	func(buf, ptr);

	OP_DLINK_FOREACH(dptr, event_list.head)
	{
		ev = dptr->data;
		snprintf(buf, (size_t)len,
		         "%-28s %-4ld seconds (frequency=%d)",
		         ev->name,
		         (long)(ev->when - op_current_time()),
		         (int)ev->frequency);
		func(buf, ptr);
	}
}

/*
 * op_set_back_events
 *
 * Move all event timestamps back by 'by' seconds (clock correction).
 */
__attribute__((cold))
void
op_set_back_events(time_t by)
{
	op_dlink_node *ptr;
	struct ev_entry *ev;

	OP_DLINK_FOREACH(ptr, event_list.head)
	{
		ev = ptr->data;
		if (ev->when > by)
			ev->when -= by;
		else
			ev->when = 0;
	}
}

/*
 * op_event_update
 *
 * Change the repeat frequency of a live event and optionally advance its
 * next-fire time if the new frequency is shorter.
 */
__attribute__((cold))
void
op_event_update(struct ev_entry *ev, time_t freq)
{
	if (__builtin_expect(ev == NULL, 0))
		return;

	ev->frequency = freq;

	time_t next = op_event_frequency(freq);
	if ((op_current_time() + next) < ev->when)
		ev->when = op_current_time() + next;
}

/*
 * op_event_next
 *
 * Return the timestamp of the earliest pending event, or -1 if none.
 */
__attribute__((hot))
time_t
op_event_next(void)
{
	return event_time_min;
}
