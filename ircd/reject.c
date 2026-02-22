/*
 *  ircd-ratbox: A slightly useful ircd
 *  reject.c: reject users with prejudice
 *
 *  Copyright (C) 2003 Aaron Sethman <androsyn@ratbox.org>
 *  Copyright (C) 2003-2005 ircd-ratbox development team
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
 */

#include "stdinc.h"
#include "client.h"
#include "s_conf.h"
#include "reject.h"
#include "s_stats.h"
#include "ircd.h"
#include "send.h"
#include "numeric.h"
#include "parse.h"
#include "hostmask.h"
#include "match.h"
#include "hash.h"

static op_patricia_tree_t *reject_tree;
static op_dlink_list delay_exit;
static op_dlink_list reject_list;
static op_dlink_list throttle_list;
static op_patricia_tree_t *throttle_tree;
static void throttle_expires(void *unused);


typedef struct _reject_data
{
	op_dlink_node rnode;
	struct ConfItem *aconf;
	const char *reason;
	time_t time;
	unsigned int count;
	uint32_t mask_hashv;
} reject_t;

typedef struct _delay_data
{
	op_dlink_node node;
	op_fde_t *F;
	struct ConfItem *aconf;
	const char *reason;
} delay_t;

typedef struct _throttle
{
	op_dlink_node node;
	time_t last;
	int count;
} throttle_t;

unsigned long
delay_exit_length(void)
{
	return op_dlink_list_length(&delay_exit);
}

static void
reject_free(reject_t *rdata)
{
	struct ConfItem *aconf = rdata->aconf;

	if (aconf)
		deref_conf(aconf);

	op_free(rdata);
}

static void
reject_exit(void *unused)
{
	static char dynamic_reason[BUFSIZE];
	op_dlink_node *ptr, *ptr_next;
	delay_t *ddata;
	static const char *errbuf = "ERROR :Closing Link: (*** Banned (cache))\r\n";

	OP_DLINK_FOREACH_SAFE(ptr, ptr_next, delay_exit.head)
	{
		ddata = ptr->data;

		*dynamic_reason = '\0';

		if (ddata->aconf)
		{
			snprintf(dynamic_reason, BUFSIZE, form_str(ERR_YOUREBANNEDCREEP) "\r\n",
				me.name, "*", get_user_ban_reason(ddata->aconf));
			op_write(ddata->F, dynamic_reason, strlen(dynamic_reason));

			deref_conf(ddata->aconf);
		}
		else if (ddata->reason)
		{
			snprintf(dynamic_reason, BUFSIZE, ":%s 465 %s :%s\r\n",
				me.name, "*", ddata->reason);
			op_write(ddata->F, dynamic_reason, strlen(dynamic_reason));
		}

		op_write(ddata->F, errbuf, strlen(errbuf));
		op_close(ddata->F);
		op_free(ddata);
	}

	delay_exit.head = delay_exit.tail = NULL;
	delay_exit.length = 0;
}

static void
reject_expires(void *unused)
{
	op_dlink_node *ptr, *next;
	op_patricia_node_t *pnode;
	reject_t *rdata;

	OP_DLINK_FOREACH_SAFE(ptr, next, reject_list.head)
	{
		pnode = ptr->data;
		rdata = pnode->data;

		if(rdata->time + ConfigFileEntry.reject_duration > op_current_time())
			continue;

		op_dlinkDelete(ptr, &reject_list);
		reject_free(rdata);
		op_patricia_remove(reject_tree, pnode);
	}
}

void
init_reject(void)
{
	reject_tree = op_new_patricia(PATRICIA_BITS);
	throttle_tree = op_new_patricia(PATRICIA_BITS);
	op_event_add("reject_exit", reject_exit, NULL, DELAYED_EXIT_TIME);
	op_event_add("reject_expires", reject_expires, NULL, 60);
	op_event_add("throttle_expires", throttle_expires, NULL, 10);
}

unsigned long
throttle_size(void)
{
	unsigned long count;
	op_dlink_node *ptr;
	op_patricia_node_t *pnode;
	throttle_t *t;

	count = 0;
	OP_DLINK_FOREACH(ptr, throttle_list.head)
	{
		pnode = ptr->data;
		t = pnode->data;
		if (t->count > ConfigFileEntry.throttle_count)
			count++;
	}

	return count;
}

void
add_reject(struct Client *client_p, const char *mask1, const char *mask2, struct ConfItem *aconf, const char *reason)
{
	op_patricia_node_t *pnode;
	reject_t *rdata;
	uint32_t hashv;

	/* Reject is disabled */
	if(ConfigFileEntry.reject_after_count == 0 || ConfigFileEntry.reject_duration == 0)
		return;

	hashv = 0;
	if (mask1 != NULL)
		hashv ^= fnv_hash_upper((const unsigned char *)mask1, 32);
	if (mask2 != NULL)
		hashv ^= fnv_hash_upper((const unsigned char *)mask2, 32);

	if((pnode = op_match_ip(reject_tree, (struct sockaddr *)&client_p->localClient->ip)) != NULL)
	{
		rdata = pnode->data;
		rdata->time = op_current_time();
		rdata->count++;
	}
	else
	{
		int bitlen = 32;
		if(GET_SS_FAMILY(&client_p->localClient->ip) == AF_INET6)
			bitlen = 128;
		pnode = make_and_lookup_ip(reject_tree, (struct sockaddr *)&client_p->localClient->ip, bitlen);
		pnode->data = rdata = op_malloc(sizeof(reject_t));
		op_dlinkAddTail(pnode, &rdata->rnode, &reject_list);
		rdata->time = op_current_time();
		rdata->count = 1;
		rdata->aconf = NULL;
		rdata->reason = NULL;
	}
	rdata->mask_hashv = hashv;

	if (aconf != NULL && aconf != rdata->aconf && (aconf->status & CONF_KILL) && aconf->passwd)
	{
		if (rdata->aconf != NULL)
			deref_conf(rdata->aconf);
		aconf->clients++;
		rdata->aconf = aconf;
	}
	else if (reason != NULL)
	{
		if (rdata->aconf != NULL)
			deref_conf(rdata->aconf);
		rdata->aconf = NULL;
		rdata->reason = reason;
	}
}

int
check_reject(op_fde_t *F, struct sockaddr *addr)
{
	op_patricia_node_t *pnode;
	reject_t *rdata;
	delay_t *ddata;

	/* Reject is disabled */
	if (ConfigFileEntry.reject_after_count == 0 || ConfigFileEntry.reject_duration == 0)
		return 0;

	pnode = op_match_ip(reject_tree, addr);
	if (pnode == NULL)
		return 0;

	rdata = pnode->data;
	rdata->time = op_current_time();

	if (rdata->count <= (unsigned long)ConfigFileEntry.reject_after_count)
		return 0;

	if (rdata->aconf != NULL && rdata->aconf->status & CONF_ILLEGAL)
	{
		op_dlinkDelete(&rdata->rnode, &reject_list);
		reject_free(rdata);
		op_patricia_remove(reject_tree, pnode);
		return 0;
	}

	ddata = op_malloc(sizeof(delay_t));
	ServerStats.is_rej++;
	op_setselect(F, OP_SELECT_WRITE | OP_SELECT_READ, NULL, NULL);
	if (rdata->aconf)
	{
		ddata->aconf = rdata->aconf;
		ddata->aconf->clients++;
		ddata->reason = NULL;
	}
	else if (rdata->reason)
	{
		ddata->reason = rdata->reason;
		ddata->aconf = NULL;
	}
	else
	{
		ddata->aconf = NULL;
		ddata->reason = NULL;
	}
	ddata->F = F;
	op_dlinkAdd(ddata, &ddata->node, &delay_exit);
	return 1;
}

int
is_reject_ip(struct sockaddr *addr)
{
	op_patricia_node_t *pnode;
	reject_t *rdata;
	int duration;

	/* Reject is disabled */
	if(ConfigFileEntry.reject_after_count == 0 || ConfigFileEntry.reject_duration == 0)
		return 0;

	pnode = op_match_ip(reject_tree, addr);
	if(pnode != NULL)
	{
		rdata = pnode->data;

		if(rdata->count > (unsigned long)ConfigFileEntry.reject_after_count)
		{
			duration = rdata->time + ConfigFileEntry.reject_duration - op_current_time();
			return duration > 0 ? duration : 1;
		}
	}
	return 0;
}

void
flush_reject(void)
{
	op_dlink_node *ptr, *next;
	op_patricia_node_t *pnode;
	reject_t *rdata;

	OP_DLINK_FOREACH_SAFE(ptr, next, reject_list.head)
	{
		pnode = ptr->data;
		rdata = pnode->data;
		op_dlinkDelete(ptr, &reject_list);
		reject_free(rdata);
		op_patricia_remove(reject_tree, pnode);
	}
}

int
remove_reject_ip(const char *ip)
{
	op_patricia_node_t *pnode;

	/* Reject is disabled */
	if(ConfigFileEntry.reject_after_count == 0 || ConfigFileEntry.reject_duration == 0)
		return -1;

	if((pnode = op_match_string(reject_tree, ip)) != NULL)
	{
		reject_t *rdata = pnode->data;
		op_dlinkDelete(&rdata->rnode, &reject_list);
		reject_free(rdata);
		op_patricia_remove(reject_tree, pnode);
		return 1;
	}
	return 0;
}

int
remove_reject_mask(const char *mask1, const char *mask2)
{
	op_dlink_node *ptr, *next;
	op_patricia_node_t *pnode;
	reject_t *rdata;
	uint32_t hashv;
	int n = 0;

	hashv = 0;
	if (mask1 != NULL)
		hashv ^= fnv_hash_upper((const unsigned char *)mask1, 32);
	if (mask2 != NULL)
		hashv ^= fnv_hash_upper((const unsigned char *)mask2, 32);
	OP_DLINK_FOREACH_SAFE(ptr, next, reject_list.head)
	{
		pnode = ptr->data;
		rdata = pnode->data;
		if (rdata->mask_hashv == hashv)
		{
			op_dlinkDelete(ptr, &reject_list);
			reject_free(rdata);
			op_patricia_remove(reject_tree, pnode);
			n++;
		}
	}
	return n;
}

int
throttle_add(struct sockaddr *addr)
{
	throttle_t *t;
	op_patricia_node_t *pnode;

	if((pnode = op_match_ip(throttle_tree, addr)) != NULL)
	{
		t = pnode->data;

		if(t->count > ConfigFileEntry.throttle_count)
		{
			ServerStats.is_thr++;
			return 1;
		}
		/* Stop penalizing them after they've been throttled */
		t->last = op_current_time();
		t->count++;

	} else {
		int bitlen = 32;
		if(GET_SS_FAMILY(addr) == AF_INET6)
			bitlen = 128;
		t = op_malloc(sizeof(throttle_t));
		t->last = op_current_time();
		t->count = 1;
		pnode = make_and_lookup_ip(throttle_tree, addr, bitlen);
		pnode->data = t;
		op_dlinkAdd(pnode, &t->node, &throttle_list);
	}
	return 0;
}

int
is_throttle_ip(struct sockaddr *addr)
{
	throttle_t *t;
	op_patricia_node_t *pnode;
	int duration;

	if((pnode = op_match_ip(throttle_tree, addr)) != NULL)
	{
		t = pnode->data;
		if(t->count > ConfigFileEntry.throttle_count)
		{
			duration = t->last + ConfigFileEntry.throttle_duration - op_current_time();
			return duration > 0 ? duration : 1;
		}
	}
	return 0;
}

void
flush_throttle(void)
{
	op_dlink_node *ptr, *next;
	op_patricia_node_t *pnode;
	throttle_t *t;

	OP_DLINK_FOREACH_SAFE(ptr, next, throttle_list.head)
	{
		pnode = ptr->data;
		t = pnode->data;

		op_dlinkDelete(ptr, &throttle_list);
		op_free(t);
		op_patricia_remove(throttle_tree, pnode);
	}
}

static void
throttle_expires(void *unused)
{
	op_dlink_node *ptr, *next;
	op_patricia_node_t *pnode;
	throttle_t *t;

	OP_DLINK_FOREACH_SAFE(ptr, next, throttle_list.head)
	{
		pnode = ptr->data;
		t = pnode->data;

		if(t->last + ConfigFileEntry.throttle_duration > op_current_time())
			continue;

		op_dlinkDelete(ptr, &throttle_list);
		op_free(t);
		op_patricia_remove(throttle_tree, pnode);
	}
}

