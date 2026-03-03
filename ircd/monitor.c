/*
 * ophion: an advanced internet relay chat daemon.
 * monitor.c: Server-side nick notify (MONITOR) list management.
 *
 * Copyright (C) 2026 ophion development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301
 * USA
 */

#include "stdinc.h"
#include "client.h"
#include "monitor.h"
#include "hash.h"
#include "numeric.h"
#include "send.h"
#include "op_radixtree.h"

static op_radixtree *monitor_tree;
static op_bh *monitor_heap;

void
init_monitor(void)
{
	monitor_tree = op_radixtree_create("monitor lists", irccasecanon);
	monitor_heap = op_bh_create(sizeof(struct monitor), 256, "monitor_heap");
}

struct monitor *
find_monitor(const char *name, int add)
{
	struct monitor *monptr;

	monptr = op_radixtree_retrieve(monitor_tree, name);
	if(monptr != NULL)
		return monptr;

	if(!add)
		return NULL;

	monptr = op_bh_alloc(monitor_heap);
	op_strlcpy(monptr->name, name, sizeof(monptr->name));
	op_radixtree_add(monitor_tree, monptr->name, monptr);

	return monptr;
}

void
free_monitor(struct monitor *monptr)
{
	if(op_dlink_list_length(&monptr->users) > 0)
		return;

	op_radixtree_delete(monitor_tree, monptr->name);
	op_bh_free(monitor_heap, monptr);
}

void
monitor_signon(struct Client *client_p)
{
	char buf[USERHOST_REPLYLEN];
	struct monitor *monptr = find_monitor(client_p->name, 0);

	if(monptr == NULL)
		return;

	snprintf(buf, sizeof(buf), "%s!%s@%s",
		 client_p->name, client_p->username, client_p->host);

	sendto_monitor(client_p, monptr, form_str(RPL_MONONLINE), me.name, "*", buf);
}

void
monitor_signoff(struct Client *client_p)
{
	struct monitor *monptr = find_monitor(client_p->name, 0);

	if(monptr == NULL)
		return;

	sendto_monitor(client_p, monptr, form_str(RPL_MONOFFLINE),
		       me.name, "*", client_p->name);
}

void
clear_monitor(struct Client *client_p)
{
	struct monitor *monptr;
	op_dlink_node *ptr, *next_ptr;

	OP_DLINK_FOREACH_SAFE(ptr, next_ptr, client_p->localClient->monitor_list.head)
	{
		monptr = ptr->data;

		op_dlinkFindDestroy(client_p, &monptr->users);
		op_free_dlink_node(ptr);

		free_monitor(monptr);
	}

	client_p->localClient->monitor_list.head = client_p->localClient->monitor_list.tail = NULL;
	client_p->localClient->monitor_list.length = 0;
}
