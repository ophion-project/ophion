/*
 * ophion: an advanced internet relay chat daemon.
 * channel_access.c: Channel access list management.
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
#include "channel_access.h"
#include "s_assert.h"

struct AccessEntry *
channel_access_upsert(struct Channel *chptr, struct Client *source_p,
		      const char *mask, unsigned int flags)
{
	s_assert(chptr != NULL);
	s_assert(source_p != NULL);
	s_assert(mask != NULL);

	channel_access_delete(chptr, mask);

	struct AccessEntry *ae = op_malloc(sizeof(*ae));
	ae->mask  = op_strdup(mask);
	ae->who   = op_strdup(source_p->name);
	ae->flags = flags;
	ae->when  = op_current_time();

	op_dlinkAdd(ae, &ae->node, &chptr->access_list);

	return ae;
}

struct AccessEntry *
channel_access_find(struct Channel *chptr, const char *mask)
{
	s_assert(chptr != NULL);
	s_assert(mask != NULL);

	op_dlink_node *iter;

	OP_DLINK_FOREACH(iter, chptr->access_list.head)
	{
		struct AccessEntry *ae = iter->data;

		if(!op_strcasecmp(ae->mask, mask))
			return ae;
	}

	return NULL;
}

static void
access_entry_free(struct Channel *chptr, struct AccessEntry *ae)
{
	s_assert(chptr != NULL);
	s_assert(ae != NULL);

	op_dlinkDelete(&ae->node, &chptr->access_list);
	op_free(ae->mask);
	op_free(ae->who);
	op_free(ae);
}

void
channel_access_delete(struct Channel *chptr, const char *mask)
{
	s_assert(chptr != NULL);
	s_assert(mask != NULL);

	struct AccessEntry *ae = channel_access_find(chptr, mask);

	if(ae != NULL)
		access_entry_free(chptr, ae);
}

void
channel_access_clear(struct Channel *chptr)
{
	s_assert(chptr != NULL);

	op_dlink_node *iter, *next;

	OP_DLINK_FOREACH_SAFE(iter, next, chptr->access_list.head)
		access_entry_free(chptr, iter->data);
}

struct AccessEntry *
channel_access_match(struct Channel *chptr, struct Client *client_p)
{
	s_assert(chptr != NULL);
	s_assert(client_p != NULL);

	if(!MyClient(client_p))
		return NULL;

	struct matchset ms;
	matchset_for_client(client_p, &ms);

	op_dlink_node *iter;

	OP_DLINK_FOREACH(iter, chptr->access_list.head)
	{
		struct AccessEntry *ae = iter->data;

		if(matches_mask(&ms, ae->mask))
			return ae;

		if(match_extban(ae->mask, client_p, chptr, CHFL_ACL))
			return ae;
	}

	return NULL;
}

struct AccessEntry *
channel_access_best_match(struct Channel *chptr, struct Client *client_p)
{
	s_assert(chptr != NULL);
	s_assert(client_p != NULL);

	if(!MyClient(client_p))
		return NULL;

	struct matchset ms;
	matchset_for_client(client_p, &ms);

	struct AccessEntry *best = NULL;
	op_dlink_node *iter;

	OP_DLINK_FOREACH(iter, chptr->access_list.head)
	{
		struct AccessEntry *ae = iter->data;
		int matched = matches_mask(&ms, ae->mask) ||
		              match_extban(ae->mask, client_p, chptr, CHFL_ACL);

		if(matched && (best == NULL || ae->flags > best->flags))
			best = ae;
	}

	return best;
}

int
channel_access_delete_wildcard(struct Channel *chptr, const char *pattern)
{
	s_assert(chptr != NULL);
	s_assert(pattern != NULL);

	int count = 0;
	op_dlink_node *iter, *next;

	OP_DLINK_FOREACH_SAFE(iter, next, chptr->access_list.head)
	{
		struct AccessEntry *ae = iter->data;

		if(match(pattern, ae->mask))
		{
			access_entry_free(chptr, ae);
			count++;
		}
	}

	return count;
}
