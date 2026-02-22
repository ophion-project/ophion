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

static time_t event_time_min = -1;

/*
 * struct ev_entry *
 * op_event_find(EVH *func, void *arg)
 *
 * Input: Event function and the argument passed to it
 * Output: Index to the slow in the event_table
 * Side Effects: None
 */
static struct ev_entry *
op_event_find(EVH * func, void *arg)
{
	op_dlink_node *ptr;
	struct ev_entry *ev;
	OP_DLINK_FOREACH(ptr, event_list.head)
	{
		ev = ptr->data;
		if((ev->func == func) && (ev->arg == arg))
			return ev;
	}

	return NULL;
}

static
struct ev_entry *
op_event_add_common(const char *name, EVH * func, void *arg, time_t when, time_t frequency)
{
	struct ev_entry *ev;
	ev = op_malloc(sizeof(struct ev_entry));
	ev->func = func;
	ev->name = op_strndup(name, EV_NAME_LEN);
	ev->arg = arg;
	ev->when = op_current_time() + when;
	ev->next = when;
	ev->frequency = frequency;
	ev->dead = 0;

	if((ev->when < event_time_min) || (event_time_min == -1))
		event_time_min = ev->when;

	op_dlinkAdd(ev, &ev->node, &event_list);
	op_io_sched_event(ev, when);
	return ev;
}

/*
 * struct ev_entry *
 * op_event_add(const char *name, EVH *func, void *arg, time_t when)
 *
 * Input: Name of event, function to call, arguments to pass, and frequency
 *	  of the event.
 * Output: None
 * Side Effects: Adds the event to the event list.
 */
struct ev_entry *
op_event_add(const char *name, EVH * func, void *arg, time_t when)
{
	if (op_unlikely(when <= 0)) {
		op_lib_log("op_event_add: tried to schedule %s event with a delay of "
			"%d seconds", name, (int) when);
		when = 1;
	}

	return op_event_add_common(name, func, arg, when, when);
}

struct ev_entry *
op_event_addonce(const char *name, EVH * func, void *arg, time_t when)
{
	if (op_unlikely(when <= 0)) {
		op_lib_log("op_event_addonce: tried to schedule %s event to run in "
			"%d seconds", name, (int) when);
		when = 1;
	}

	return op_event_add_common(name, func, arg, when, 0);
}

/*
 * void op_event_delete(struct ev_entry *ev)
 *
 * Input: pointer to ev_entry for the event
 * Output: None
 * Side Effects: Removes the event from the event list
 */
void
op_event_delete(struct ev_entry *ev)
{
	if(ev == NULL)
		return;

	ev->dead = 1;

	op_io_unsched_event(ev);
}

/*
 * void op_event_find_delete(EVH *func, void *arg)
 *
 * Input: pointer to func and data
 * Output: None
 * Side Effects: Removes the event from the event list
 */
void
op_event_find_delete(EVH * func, void *arg)
{
	op_event_delete(op_event_find(func, arg));
}

static time_t
op_event_frequency(time_t frequency)
{
	if(frequency < 0)
	{
		const time_t two_third = (2 * labs(frequency)) / 3;
		frequency = two_third + ((rand() % 1000) * two_third) / 1000;
	}
	return frequency;
}

/*
 * struct ev_entry *
 * op_event_addish(const char *name, EVH *func, void *arg, time_t delta_isa)
 *
 * Input: Name of event, function to call, arguments to pass, and frequency
 *	  of the event.
 * Output: None
 * Side Effects: Adds the event to the event list within +- 1/3 of the
 *	         specified frequency.
 */
struct ev_entry *
op_event_addish(const char *name, EVH * func, void *arg, time_t delta_ish)
{
	delta_ish = labs(delta_ish);
	if(delta_ish >= 3.0)
		delta_ish = -delta_ish;
	return op_event_add_common(name, func, arg,
		op_event_frequency(delta_ish), delta_ish);
}


void
op_run_one_event(struct ev_entry *ev)
{
	op_strlcpy(last_event_ran, ev->name, sizeof(last_event_ran));
	ev->func(ev->arg);
	if(!ev->frequency)
	{
		op_event_delete(ev);
		return;
	}
	ev->when = op_current_time() + op_event_frequency(ev->frequency);
	if((ev->when < event_time_min) || (event_time_min == -1))
		event_time_min = ev->when;
}

/*
 * void op_event_run(void)
 *
 * Input: None
 * Output: None
 * Side Effects: Runs pending events in the event list
 */
void
op_event_run(void)
{
	op_dlink_node *ptr, *next;
	struct ev_entry *ev;

	if(op_io_supports_event())
		return;

	event_time_min = -1;
	OP_DLINK_FOREACH_SAFE(ptr, next, event_list.head)
	{
		ev = ptr->data;
		if (ev->dead)
		{
			op_dlinkDelete(&ev->node, &event_list);
			op_free(ev->name);
			op_free(ev);
			continue;
		}
		if(ev->when <= op_current_time())
		{
			op_strlcpy(last_event_ran, ev->name, sizeof(last_event_ran));
			ev->func(ev->arg);

			/* event is scheduled more than once */
			if(ev->frequency)
			{
				ev->when = op_current_time() + op_event_frequency(ev->frequency);
				if((ev->when < event_time_min) || (event_time_min == -1))
					event_time_min = ev->when;
			}
			else
			{
				op_dlinkDelete(&ev->node, &event_list);
				op_free(ev->name);
				op_free(ev);
			}
		}
		else
		{
			if((ev->when < event_time_min) || (event_time_min == -1))
				event_time_min = ev->when;
		}
	}
}

void
op_event_io_register_all(void)
{
	op_dlink_node *ptr;
	struct ev_entry *ev;

	if(!op_io_supports_event())
		return;

	OP_DLINK_FOREACH(ptr, event_list.head)
	{
		ev = ptr->data;
		op_io_sched_event(ev, ev->next);
	}
}

/*
 * void op_event_init(void)
 *
 * Input: None
 * Output: None
 * Side Effects: Initializes the event system.
 */
void
op_event_init(void)
{
	op_strlcpy(last_event_ran, "NONE", sizeof(last_event_ran));
}

void
op_dump_events(void (*func) (char *, void *), void *ptr)
{
	int len;
	char buf[512];
	op_dlink_node *dptr;
	struct ev_entry *ev;
	len = sizeof(buf);

	snprintf(buf, len, "Last event to run: %s", last_event_ran);
	func(buf, ptr);

	op_strlcpy(buf, "Operation                    Next Execution", len);
	func(buf, ptr);

	OP_DLINK_FOREACH(dptr, event_list.head)
	{
		ev = dptr->data;
		snprintf(buf, len, "%-28s %-4ld seconds (frequency=%d)", ev->name,
			    ev->when - (long)op_current_time(), (int)ev->frequency);
		func(buf, ptr);
	}
}

/*
 * void op_set_back_events(time_t by)
 * Input: Time to set back events by.
 * Output: None.
 * Side-effects: Sets back all events by "by" seconds.
 */
void
op_set_back_events(time_t by)
{
	op_dlink_node *ptr;
	struct ev_entry *ev;
	OP_DLINK_FOREACH(ptr, event_list.head)
	{
		ev = ptr->data;
		if(ev->when > by)
			ev->when -= by;
		else
			ev->when = 0;
	}
}

void
op_event_update(struct ev_entry *ev, time_t freq)
{
	if(ev == NULL)
		return;

	ev->frequency = freq;

	/* update when it's scheduled to run if it's higher
	 * than the new frequency
	 */
	time_t next = op_event_frequency(freq);
	if((op_current_time() + next) < ev->when)
		ev->when = op_current_time() + next;
	return;
}

time_t
op_event_next(void)
{
	return event_time_min;
}
