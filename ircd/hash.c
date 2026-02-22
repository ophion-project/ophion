/*
 * ophion: next-generation ircd.
 * hash.c: Hash / lookup tables.
 *
 * Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 * Copyright (C) 1996-2002 Hybrid Development Team
 * Copyright (C) 2002-2005 ircd-ratbox development team
 * Copyright (C) 2025      ophion development team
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
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#include "stdinc.h"
#include "ircd_defs.h"
#include "s_conf.h"
#include "channel.h"
#include "client.h"
#include "hash.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "send.h"
#include "msg.h"
#include "cache.h"
#include "s_newconf.h"
#include "s_assert.h"
#include "rb_dictionary.h"
#include "rb_radixtree.h"

/* -------------------------------------------------------------------------
 * Global tree handles
 * ---------------------------------------------------------------------- */

rb_dictionary *client_connid_tree = NULL;
rb_radixtree  *client_id_tree     = NULL;
rb_radixtree  *client_name_tree   = NULL;

rb_radixtree  *channel_tree  = NULL;
rb_radixtree  *resv_tree     = NULL;
rb_radixtree  *hostname_tree = NULL;

/* -------------------------------------------------------------------------
 * Initialisation
 * ---------------------------------------------------------------------- */

void
init_hash(void)
{
	client_connid_tree = rb_dictionary_create("client connid", rb_uint32cmp);
	client_id_tree     = rb_radixtree_create("client id", NULL);
	client_name_tree   = rb_radixtree_create("client name", irccasecanon);

	channel_tree  = rb_radixtree_create("channel",  irccasecanon);
	resv_tree     = rb_radixtree_create("resv",     irccasecanon);
	hostname_tree = rb_radixtree_create("hostname", irccasecanon);
}

/* -------------------------------------------------------------------------
 * FNV-1a hash functions
 * ---------------------------------------------------------------------- */

uint32_t
fnv_hash_upper(const unsigned char *s, int bits)
{
	uint32_t h = FNV1_32_INIT;

	while (*s)
	{
		h ^= irctoupper(*s++);
		h += (h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24);
	}
	if (bits < 32)
		h = ((h >> bits) ^ h) & ((1 << bits) - 1);
	return h;
}

uint32_t
fnv_hash(const unsigned char *s, int bits)
{
	uint32_t h = FNV1_32_INIT;

	while (*s)
	{
		h ^= *s++;
		h += (h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24);
	}
	if (bits < 32)
		h = ((h >> bits) ^ h) & ((1 << bits) - 1);
	return h;
}

uint32_t
fnv_hash_len(const unsigned char *s, int bits, int len)
{
	uint32_t h = FNV1_32_INIT;
	const unsigned char *end = s + len;

	while (*s && s < end)
	{
		h ^= *s++;
		h += (h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24);
	}
	if (bits < 32)
		h = ((h >> bits) ^ h) & ((1 << bits) - 1);
	return h;
}

uint32_t
fnv_hash_upper_len(const unsigned char *s, int bits, int len)
{
	uint32_t h = FNV1_32_INIT;
	const unsigned char *end = s + len;

	while (*s && s < end)
	{
		h ^= irctoupper(*s++);
		h += (h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24);
	}
	if (bits < 32)
		h = ((h >> bits) ^ h) & ((1 << bits) - 1);
	return h;
}

/* -------------------------------------------------------------------------
 * Client UID / SID hash
 * ---------------------------------------------------------------------- */

void
add_to_id_hash(const char *name, struct Client *client_p)
{
	if (EmptyString(name) || client_p == NULL)
		return;

	rb_radixtree_add(client_id_tree, name, client_p);
}

void
del_from_id_hash(const char *id, struct Client *client_p)
{
	s_assert(id != NULL);
	s_assert(client_p != NULL);
	if (EmptyString(id) || client_p == NULL)
		return;

	rb_radixtree_delete(client_id_tree, id);
}

struct Client *
find_id(const char *name)
{
	if (EmptyString(name))
		return NULL;

	return rb_radixtree_retrieve(client_id_tree, name);
}

/* -------------------------------------------------------------------------
 * Client nick / server-name hash
 * ---------------------------------------------------------------------- */

void
add_to_client_hash(const char *name, struct Client *client_p)
{
	s_assert(name != NULL);
	s_assert(client_p != NULL);
	if (EmptyString(name) || client_p == NULL)
		return;

	rb_radixtree_add(client_name_tree, name, client_p);
}

void
del_from_client_hash(const char *name, struct Client *client_p)
{
	/* No s_asserts: can be called for unregistered clients. */
	if (EmptyString(name) || client_p == NULL)
		return;

	rb_radixtree_delete(client_name_tree, name);
}

struct Client *
find_client(const char *name)
{
	s_assert(name != NULL);
	if (EmptyString(name))
		return NULL;

	/* UIDs start with a digit; route them to the ID tree. */
	if (IsDigit(*name))
		return find_id(name);

	return rb_radixtree_retrieve(client_name_tree, name);
}

struct Client *
find_named_client(const char *name)
{
	s_assert(name != NULL);
	if (EmptyString(name))
		return NULL;

	return rb_radixtree_retrieve(client_name_tree, name);
}

struct Client *
find_server(struct Client *source_p, const char *name)
{
	if (EmptyString(name))
		return NULL;

	if ((source_p == NULL || !MyClient(source_p)) &&
	    IsDigit(*name) && strlen(name) == 3)
		return find_id(name);

	struct Client *target_p = rb_radixtree_retrieve(client_name_tree, name);
	if (target_p != NULL && (IsServer(target_p) || IsMe(target_p)))
		return target_p;

	return NULL;
}

/* -------------------------------------------------------------------------
 * Hostname hash (one dlink list per hostname)
 * ---------------------------------------------------------------------- */

void
add_to_hostname_hash(const char *hostname, struct Client *client_p)
{
	s_assert(hostname != NULL);
	s_assert(client_p != NULL);
	if (EmptyString(hostname) || client_p == NULL)
		return;

	rb_dlink_list *list = rb_radixtree_retrieve(hostname_tree, hostname);
	if (list != NULL)
	{
		rb_dlinkAddAlloc(client_p, list);
		return;
	}

	list = rb_malloc(sizeof(*list));
	rb_radixtree_add(hostname_tree, hostname, list);
	rb_dlinkAddAlloc(client_p, list);
}

void
del_from_hostname_hash(const char *hostname, struct Client *client_p)
{
	if (hostname == NULL || client_p == NULL)
		return;

	rb_dlink_list *list = rb_radixtree_retrieve(hostname_tree, hostname);
	if (list == NULL)
		return;

	rb_dlinkFindDestroy(client_p, list);

	if (rb_dlink_list_length(list) == 0)
	{
		rb_radixtree_delete(hostname_tree, hostname);
		rb_free(list);
	}
}

rb_dlink_node *
find_hostname(const char *hostname)
{
	if (EmptyString(hostname))
		return NULL;

	rb_dlink_list *hlist = rb_radixtree_retrieve(hostname_tree, hostname);
	return hlist ? hlist->head : NULL;
}

/* -------------------------------------------------------------------------
 * Channel hash
 * ---------------------------------------------------------------------- */

void
del_from_channel_hash(const char *name, struct Channel *chptr)
{
	s_assert(name != NULL);
	s_assert(chptr != NULL);
	if (EmptyString(name) || chptr == NULL)
		return;

	rb_radixtree_delete(channel_tree, name);
}

struct Channel *
find_channel(const char *name)
{
	s_assert(name != NULL);
	if (EmptyString(name))
		return NULL;

	return rb_radixtree_retrieve(channel_tree, name);
}

/*
 * get_or_create_channel - look up a channel by name, allocating it if new.
 *
 * Returns the channel pointer, or NULL for an illegal name.
 * *isnew (if non-NULL) is set to true when the channel was created.
 */
struct Channel *
get_or_create_channel(struct Client *client_p, const char *chname, bool *isnew)
{
	if (EmptyString(chname))
		return NULL;

	const char *s = chname;
	size_t len = strlen(s);

	if (len > CHANNELLEN)
	{
		if (IsServer(client_p))
			sendto_realops_snomask(SNO_DEBUG, L_ALL,
				"*** Long channel name from %s (%zu > %d): %s",
				client_p->name, len, CHANNELLEN, s);
		len = CHANNELLEN;
		char *t = LOCAL_COPY(s);
		t[len] = '\0';
		s = t;
	}

	struct Channel *chptr = rb_radixtree_retrieve(channel_tree, s);
	if (chptr != NULL)
	{
		if (isnew != NULL)
			*isnew = false;
		return chptr;
	}

	if (isnew != NULL)
		*isnew = true;

	chptr = allocate_channel(s);
	chptr->channelts = rb_current_time();

	rb_dlinkAdd(chptr, &chptr->node, &global_channel_list);
	rb_radixtree_add(channel_tree, chptr->chname, chptr);

	return chptr;
}

/* -------------------------------------------------------------------------
 * RESV hash
 * ---------------------------------------------------------------------- */

void
add_to_resv_hash(const char *name, struct ConfItem *aconf)
{
	s_assert(!EmptyString(name));
	s_assert(aconf != NULL);
	if (EmptyString(name) || aconf == NULL)
		return;

	rb_radixtree_add(resv_tree, name, aconf);
}

void
del_from_resv_hash(const char *name, struct ConfItem *aconf)
{
	s_assert(name != NULL);
	s_assert(aconf != NULL);
	if (EmptyString(name) || aconf == NULL)
		return;

	rb_radixtree_delete(resv_tree, name);
}

struct ConfItem *
hash_find_resv(const char *name)
{
	s_assert(name != NULL);
	if (EmptyString(name))
		return NULL;

	struct ConfItem *aconf = rb_radixtree_retrieve(resv_tree, name);
	if (aconf != NULL)
	{
		aconf->port++;
		return aconf;
	}

	return NULL;
}

void
clear_resv_hash(void)
{
	struct ConfItem *aconf;
	rb_radixtree_iteration_state iter;

	RB_RADIXTREE_FOREACH(aconf, &iter, resv_tree)
	{
		if (aconf->hold)
			continue;   /* skip temporary RESVs */
		rb_radixtree_delete(resv_tree, aconf->host);
		free_conf(aconf);
	}
}

/* -------------------------------------------------------------------------
 * Connection-ID (connid) dictionary
 * ---------------------------------------------------------------------- */

void
add_to_cli_connid_hash(struct Client *client_p, uint32_t id)
{
	rb_dictionary_add(client_connid_tree, RB_UINT_TO_POINTER(id), client_p);
}

void
del_from_cli_connid_hash(uint32_t id)
{
	rb_dictionary_delete(client_connid_tree, RB_UINT_TO_POINTER(id));
}

struct Client *
find_cli_connid_hash(uint32_t connid)
{
	return rb_dictionary_retrieve(client_connid_tree, RB_UINT_TO_POINTER(connid));
}
