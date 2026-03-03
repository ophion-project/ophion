/*
 *  ophion: an advanced internet relay chat daemon.
 *  scache.c: Server names cache.
 *
 *  Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 *  Copyright (C) 1996-2002 Hybrid Development Team
 *  Copyright (C) 2002-2005 ircd-ratbox development team
 *  Copyright (C) 2024 ophion development team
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
 *  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307
 *  USA
 */

#include "stdinc.h"
#include "client.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "send.h"
#include "scache.h"
#include "s_conf.h"
#include "s_assert.h"
#include "op_radixtree.h"

#define SC_ONLINE 1
#define SC_HIDDEN 2

struct scache_entry
{
	char name[HOSTLEN + 1];
	char info[REALLEN + 1];
	int flags;
	time_t known_since;
	time_t last_connect;
	time_t last_split;
};

static op_radixtree *scache_tree = NULL;

void
clear_scache_hash_table(void)
{
	scache_tree = op_radixtree_create("server names cache", irccasecanon);
}

static struct scache_entry *
find_or_add(const char *name)
{
	struct scache_entry *ptr = op_radixtree_retrieve(scache_tree, name);
	if(ptr != NULL)
		return ptr;

	ptr = op_malloc(sizeof(struct scache_entry));

	op_strlcpy(ptr->name, name, sizeof(ptr->name));
	ptr->info[0] = '\0';
	ptr->flags = 0;
	ptr->known_since = op_current_time();
	ptr->last_connect = 0;
	ptr->last_split = 0;

	op_radixtree_add(scache_tree, ptr->name, ptr);

	return ptr;
}

struct scache_entry *
scache_connect(const char *name, const char *info, int hidden)
{
	struct scache_entry *ptr = find_or_add(name);

	op_strlcpy(ptr->info, info, sizeof(ptr->info));
	ptr->flags |= SC_ONLINE;
	if(hidden)
		ptr->flags |= SC_HIDDEN;
	else
		ptr->flags &= ~SC_HIDDEN;
	ptr->last_connect = op_current_time();
	return ptr;
}

void
scache_split(struct scache_entry *ptr)
{
	if(ptr == NULL)
		return;
	ptr->flags &= ~SC_ONLINE;
	ptr->last_split = op_current_time();
}

const char *
scache_get_name(struct scache_entry *ptr)
{
	return ptr->name;
}

void
scache_send_flattened_links(struct Client *source_p)
{
	struct scache_entry *scache_ptr;
	op_radixtree_iteration_state iter;

	OP_RADIXTREE_FOREACH(scache_ptr, &iter, scache_tree)
	{
		bool show;
		if(!irccmp(scache_ptr->name, me.name))
			show = false;
		else if(scache_ptr->flags & SC_HIDDEN && !ConfigServerHide.disable_hidden)
			show = false;
		else if(scache_ptr->flags & SC_ONLINE)
			show = scache_ptr->known_since < op_current_time() - ConfigServerHide.links_delay;
		else
			show = scache_ptr->last_split > op_current_time() - ConfigServerHide.links_delay &&
			       scache_ptr->last_split - scache_ptr->known_since > ConfigServerHide.links_delay;

		if(show)
			sendto_one_numeric(source_p, RPL_LINKS, form_str(RPL_LINKS),
					   scache_ptr->name, me.name, 1, scache_ptr->info);
	}
	sendto_one_numeric(source_p, RPL_LINKS, form_str(RPL_LINKS),
			   me.name, me.name, 0, me.info);

	sendto_one_numeric(source_p, RPL_ENDOFLINKS, form_str(RPL_ENDOFLINKS), "*");
}

#define MISSING_TIMEOUT 86400

void
scache_send_missing(struct Client *source_p)
{
	struct scache_entry *scache_ptr;
	op_radixtree_iteration_state iter;

	OP_RADIXTREE_FOREACH(scache_ptr, &iter, scache_tree)
	{
		if(!(scache_ptr->flags & SC_ONLINE) && scache_ptr->last_split > op_current_time() - MISSING_TIMEOUT)
			sendto_one_numeric(source_p, RPL_MAP, "** %s (recently split)",
					   scache_ptr->name);
	}
}

void
count_scache(size_t *number_servers_cached, size_t *mem_servers_cached)
{
	struct scache_entry *scache_ptr;
	op_radixtree_iteration_state iter;

	*number_servers_cached = 0;
	*mem_servers_cached = 0;

	OP_RADIXTREE_FOREACH(scache_ptr, &iter, scache_tree)
	{
		(*number_servers_cached)++;
		*mem_servers_cached += sizeof(struct scache_entry);
	}
}
