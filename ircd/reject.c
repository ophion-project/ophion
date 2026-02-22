/*
 *  ircd-ratbox: A slightly useful ircd
 *  reject.c: reject users with prejudice
 *
 *  Copyright (C) 2003 Aaron Sethman <androsyn@ratbox.org>
 *  Copyright (C) 2003-2005 ircd-ratbox development team
 *  Copyright (C) 2026 ophion development team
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
static void throttle_expires(void *unused);

/* -------------------------------------------------------------------------
 * Throttle: generational O(1) hash table
 *
 * Replaces the old patricia-tree + dlink-list throttle with a fixed-size
 * open-addressing hash table.  Every THROTTLE_GEN_TTL seconds the entire
 * table is zeroed ("new generation"), so entries never need individual
 * deletion — expired entries are evicted implicitly by the generation roll.
 *
 * Lookup and insert are O(1) with low constant: ~1–2 cache misses for
 * typical load factors (<5% of the 65536-entry table).
 * ---------------------------------------------------------------------- */

#define THROTTLE_HTAB_BITS  16
#define THROTTLE_HTAB_SIZE  (1u << THROTTLE_HTAB_BITS)   /* 65 536 */
#define THROTTLE_HTAB_MASK  (THROTTLE_HTAB_SIZE - 1)
#define THROTTLE_MAX_PROBE  16   /* give up after this many consecutive misses */

typedef struct {
	uint8_t  addr[16];  /* raw address bytes (first 4 for IPv4, all 16 for IPv6) */
	uint8_t  addrlen;   /* 4 = IPv4, 16 = IPv6; 0 = empty slot */
	uint8_t  count;     /* connection count this generation (saturates at 255) */
	uint16_t _pad;      /* reserved, zeroed */
} throttle_entry_t;

/* One entry = 20 bytes; entire table = 20 * 65536 = 1 310 720 bytes (~1.25 MB).
 * That fits in L3 cache on any modern server, so scanning all entries on
 * generation rollover is fast (~1 ms). */
static throttle_entry_t throttle_htab[THROTTLE_HTAB_SIZE];
static time_t throttle_gen_start = 0; /* when the current generation began */

static inline uint32_t
throttle_hash(const struct sockaddr *addr)
{
	uint32_t h;
	if(addr->sa_family == AF_INET) {
		uint32_t v4 = ((const struct sockaddr_in *)addr)->sin_addr.s_addr;
		/* Fibonacci/Knuth multiplicative hash */
		h = v4 * UINT32_C(2654435761);
	} else {
		const uint8_t *b = ((const struct sockaddr_in6 *)addr)->sin6_addr.s6_addr;
		h = UINT32_C(2166136261);
		for(int i = 0; i < 16; i++)
			h = (h ^ b[i]) * UINT32_C(16777619);
	}
	return (h >> (32 - THROTTLE_HTAB_BITS)) & THROTTLE_HTAB_MASK;
}

static inline bool
throttle_entry_matches(const throttle_entry_t *e, const struct sockaddr *addr)
{
	if(addr->sa_family == AF_INET)
		return e->addrlen == 4 &&
		       memcmp(e->addr, &((const struct sockaddr_in *)addr)->sin_addr, 4) == 0;
	return e->addrlen == 16 &&
	       memcmp(e->addr, ((const struct sockaddr_in6 *)addr)->sin6_addr.s6_addr, 16) == 0;
}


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
	throttle_gen_start = op_current_time();
	op_event_add("reject_exit", reject_exit, NULL, DELAYED_EXIT_TIME);
	op_event_add("reject_expires", reject_expires, NULL, 60);
	op_event_add("throttle_expires", throttle_expires, NULL, 10);
}

unsigned long
throttle_size(void)
{
	unsigned long count = 0;
	for(uint32_t i = 0; i < THROTTLE_HTAB_SIZE; i++) {
		if(throttle_htab[i].addrlen != 0 &&
		   throttle_htab[i].count > (uint8_t)ConfigFileEntry.throttle_count)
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
	time_t now = op_current_time();

	/* Roll to a new generation if the current one has expired. */
	if(now - throttle_gen_start >= (time_t)ConfigFileEntry.throttle_duration) {
		memset(throttle_htab, 0, sizeof(throttle_htab));
		throttle_gen_start = now;
	}

	uint32_t h = throttle_hash(addr);

	/* Linear probe: scan up to THROTTLE_MAX_PROBE slots. */
	for(int probe = 0; probe < THROTTLE_MAX_PROBE; probe++) {
		uint32_t idx = (h + (uint32_t)probe) & THROTTLE_HTAB_MASK;
		throttle_entry_t *e = &throttle_htab[idx];

		if(e->addrlen == 0) {
			/* Empty slot — claim it for this address. */
			memset(e, 0, sizeof(*e));
			if(addr->sa_family == AF_INET) {
				memcpy(e->addr,
				       &((struct sockaddr_in *)addr)->sin_addr, 4);
				e->addrlen = 4;
			} else {
				memcpy(e->addr,
				       ((struct sockaddr_in6 *)addr)->sin6_addr.s6_addr, 16);
				e->addrlen = 16;
			}
			e->count = 1;
			return 0;
		}

		if(!throttle_entry_matches(e, addr))
			continue; /* different address, keep probing */

		/* Found the entry for this address. */
		if(e->count > (uint8_t)ConfigFileEntry.throttle_count) {
			ServerStats.is_thr++;
			return 1;
		}
		/* Increment count (stop penalising once throttled). */
		if(e->count < 255)
			e->count++;
		return 0;
	}

	/* Probe limit exceeded (table extremely full) — accept without throttle. */
	return 0;
}

int
is_throttle_ip(struct sockaddr *addr)
{
	time_t now = op_current_time();

	/* If the generation has rolled, no one is throttled. */
	if(now - throttle_gen_start >= (time_t)ConfigFileEntry.throttle_duration)
		return 0;

	uint32_t h = throttle_hash(addr);
	for(int probe = 0; probe < THROTTLE_MAX_PROBE; probe++) {
		uint32_t idx = (h + (uint32_t)probe) & THROTTLE_HTAB_MASK;
		const throttle_entry_t *e = &throttle_htab[idx];

		if(e->addrlen == 0)
			return 0; /* empty slot means not throttled */
		if(!throttle_entry_matches(e, addr))
			continue;

		if(e->count > (uint8_t)ConfigFileEntry.throttle_count) {
			int duration = (int)(throttle_gen_start +
				       ConfigFileEntry.throttle_duration - now);
			return duration > 0 ? duration : 1;
		}
		return 0;
	}
	return 0;
}

void
flush_throttle(void)
{
	memset(throttle_htab, 0, sizeof(throttle_htab));
	throttle_gen_start = op_current_time();
}

static void
throttle_expires(void *unused)
{
	time_t now = op_current_time();
	/* Roll to a new generation if the throttle window has elapsed. */
	if(now - throttle_gen_start >= (time_t)ConfigFileEntry.throttle_duration) {
		memset(throttle_htab, 0, sizeof(throttle_htab));
		throttle_gen_start = now;
	}
}

