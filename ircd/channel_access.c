/*
 * Ophion IRC Daemon
 * channel_access.c - channel access list management
 * Copyright (c) 2020 Ariadne Conill <ariadne@dereferenced.org>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include "stdinc.h"
#include "channel_access.h"
#include "s_assert.h"

struct AccessEntry *
channel_access_upsert(struct Channel *chptr, struct Client *source_p, const char *mask, unsigned int flags)
{
	s_assert(chptr != NULL);
	s_assert(source_p != NULL);
	s_assert(mask != NULL);

	/* delete any pre-existing entries */
	channel_access_delete(chptr, mask);

	struct AccessEntry *ae = op_malloc(sizeof(*ae));
	ae->mask = op_strdup(mask);
	ae->who = op_strdup(source_p->name);
	ae->flags = flags;
	ae->when = op_current_time();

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

		if (!op_strcasecmp(ae->mask, mask))
			return ae;
	}

	return NULL;
}

static void
channel_access_delete_one(struct Channel *chptr, struct AccessEntry *ae)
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
	if (ae == NULL)
		return;

	channel_access_delete_one(chptr, ae);
}

void
channel_access_clear(struct Channel *chptr)
{
	s_assert(chptr != NULL);

	op_dlink_node *iter, *next;

	OP_DLINK_FOREACH_SAFE(iter, next, chptr->access_list.head)
	{
		channel_access_delete_one(chptr, iter->data);
	}
}

struct AccessEntry *
channel_access_match(struct Channel *chptr, struct Client *client_p)
{
	s_assert(chptr != NULL);
	s_assert(client_p != NULL);

	if (!MyClient(client_p))
		return NULL;

	struct matchset ms;
	matchset_for_client(client_p, &ms);

	op_dlink_node *iter;
	OP_DLINK_FOREACH(iter, chptr->access_list.head)
	{
		struct AccessEntry *ae = iter->data;

		if (matches_mask(&ms, ae->mask))
			return ae;

		if (match_extban(ae->mask, client_p, chptr, CHFL_ACL))
			return ae;
	}

	return NULL;
}

/*
 * channel_access_best_match - return the highest-privilege matching entry.
 *
 * Unlike channel_access_match() which returns the first match,
 * this iterates all entries and returns the one with the highest
 * flags value (CHFL_OWNER > CHFL_CHANOP > CHFL_VOICE).
 */
struct AccessEntry *
channel_access_best_match(struct Channel *chptr, struct Client *client_p)
{
	s_assert(chptr != NULL);
	s_assert(client_p != NULL);

	if (!MyClient(client_p))
		return NULL;

	struct matchset ms;
	matchset_for_client(client_p, &ms);

	struct AccessEntry *best = NULL;
	op_dlink_node *iter;

	OP_DLINK_FOREACH(iter, chptr->access_list.head)
	{
		struct AccessEntry *ae = iter->data;
		int matched = 0;

		if (matches_mask(&ms, ae->mask))
			matched = 1;
		else if (match_extban(ae->mask, client_p, chptr, CHFL_ACL))
			matched = 1;

		if (matched && (best == NULL || ae->flags > best->flags))
			best = ae;
	}

	return best;
}

/*
 * channel_access_delete_wildcard - delete all entries matching a wildcard pattern.
 * Returns the number of entries deleted.
 */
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

		if (match(pattern, ae->mask))
		{
			channel_access_delete_one(chptr, ae);
			count++;
		}
	}

	return count;
}
