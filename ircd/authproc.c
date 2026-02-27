/*
 * ircd/authproc.c — in-process client authentication (rDNS + DNSBL)
 *
 * Replaces the authd subprocess with direct in-process DNS lookups.
 * Identd has been removed; this module handles only:
 *   1. Reverse DNS (rDNS): resolve client IP → hostname
 *   2. DNSBL: check client IP against configured blacklists
 *
 * Both checks are run in parallel.  When all checks complete the client
 * is either accepted (host set, added to global_client_list) or rejected
 * (disconnected with a reason).
 *
 * Copyright (C) 2005-2016 ircd-ratbox / charybdis development teams
 * Copyright (C) 2026 ophion development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#include "stdinc.h"
#include "op_dictionary.h"
#include "op_event.h"
#include "client.h"
#include "authproc.h"
#include "dns.h"
#include "packet.h"
#include "s_conf.h"
#include "logger.h"
#include "send.h"
#include "reject.h"
#include "snomask.h"
#include "match.h"
#include "hash.h"
#include "ircd.h"
#include "ircd_defs.h"
#include "s_assert.h"
#include "numeric.h"

/* Pointer comparator for the pending_auth dictionary.
 * Using op_uint32cmp with a cast pointer would truncate to 32 bits on
 * 64-bit platforms.  Compare the raw pointer values directly instead.
 */
static int
ptrcmp(const void *a, const void *b)
{
	if(a < b) return -1;
	if(a > b) return  1;
	return 0;
}

/* =========================================================================
 * DNSBL configuration and caching
 * ======================================================================= */

#define DNSBL_CACHE_TTL      60    /* seconds */
#define DNSBL_CACHE_MAX    4096
#define RDNS_CACHE_TTL     300    /* seconds */
#define RDNS_CACHE_MAX     4096
#define DNSBL_WARN_SECS   3600

/* IP type flags for DNSBL entries */
#define IPTYPE_IPV4  1
#define IPTYPE_IPV6  2

/* Filter types */
#define FILTER_ALL   1
#define FILTER_LAST  2

/* ---- DNSBL filter entry ------------------------------------------------ */

typedef struct
{
	int  type;
	char filter[HOSTIPLEN + 1];
	op_dlink_node node;
} dnsbl_filter_t;

/* ---- Configured DNSBL entry ------------------------------------------- */

typedef struct
{
	char host[IRCD_RES_HOSTLEN + 1];
	char reason[BUFSIZE];
	uint8_t iptype;
	op_dlink_list filters;
	bool deleted;
	int  refcount;
	unsigned int hits;
	time_t lastwarning;
} dnsbl_entry_t;

static op_dlink_list dnsbl_list;

/* ---- DNSBL result cache ------------------------------------------------ */

typedef struct
{
	char ip[HOSTIPLEN + 1];
	bool blocked;
	char bl_host[IRCD_RES_HOSTLEN + 1];
	char reason[BUFSIZE];
	time_t expires;
	op_dlink_node node;
} dnsbl_cache_t;

static op_dictionary *dnsbl_cache;
static op_dlink_list  dnsbl_cache_list;

/* ---- rDNS result cache ------------------------------------------------- */

typedef struct
{
	char ip[HOSTIPLEN + 1];
	char hostname[HOSTLEN + 1];  /* "" = use raw IP */
	time_t expires;
	op_dlink_node node;
} rdns_cache_t;

static op_dictionary *rdns_cache;
static op_dlink_list  rdns_cache_list;

static bool rdns_enabled = true;
static bool auth_disabled = false;

/* =========================================================================
 * Per-client in-flight auth state
 * ======================================================================= */

struct dnsbl_query
{
	struct client_auth_state *state;
	dnsbl_entry_t *bl;
	uint32_t query_id;
	op_dlink_node node;
};

struct client_auth_state
{
	struct Client *client_p;

	/* rDNS */
	uint32_t rdns_query_id;
	bool rdns_done;
	char resolved_host[HOSTLEN + 1];

	/* DNSBL */
	op_dlink_list dnsbl_queries;  /* in-flight dnsbl_query entries */
	bool dnsbl_done;
	bool dnsbl_blocked;
	char dnsbl_bl_host[IRCD_RES_HOSTLEN + 1];
	char dnsbl_reason[BUFSIZE];
};

/* Map: client_p (pointer) → client_auth_state */
static op_dictionary *pending_auth;

/* Global DNSBL stats dictionary (for STATS d) */
op_dictionary *dnsbl_stats;

/* OPM lists kept as stubs so newconf.c compiles without changes */
op_dlink_list opm_list;
struct OPMListener opm_listeners[LISTEN_LAST];

/* =========================================================================
 * Forward declarations
 * ======================================================================= */

static void check_auth_complete(struct client_auth_state *state);
static void client_auth_free(struct client_auth_state *state);
static void expire_auth_timeout(void *unused);

/* =========================================================================
 * Cache helpers
 * ======================================================================= */

/* ---- rDNS cache -------------------------------------------------------- */

static rdns_cache_t *
rdns_cache_get(const char *ip)
{
	rdns_cache_t *e = op_dictionary_retrieve(rdns_cache, ip);

	if(e == NULL)
		return NULL;

	if(e->expires < op_current_time())
	{
		op_dlinkDelete(&e->node, &rdns_cache_list);
		op_dictionary_delete(rdns_cache, e->ip);
		op_free(e);
		return NULL;
	}

	return e;
}

static void
rdns_cache_put(const char *ip, const char *hostname)
{
	rdns_cache_t *e = op_dictionary_retrieve(rdns_cache, ip);

	if(e != NULL)
	{
		op_dlinkDelete(&e->node, &rdns_cache_list);
		op_dictionary_delete(rdns_cache, e->ip);
		op_free(e);
	}
	else if((size_t)op_dlink_list_length(&rdns_cache_list) >= RDNS_CACHE_MAX)
	{
		rdns_cache_t *oldest = rdns_cache_list.head->data;
		op_dlinkDelete(&oldest->node, &rdns_cache_list);
		op_dictionary_delete(rdns_cache, oldest->ip);
		op_free(oldest);
	}

	e = op_malloc(sizeof(*e));
	op_strlcpy(e->ip, ip, sizeof(e->ip));
	op_strlcpy(e->hostname, hostname ? hostname : "", sizeof(e->hostname));
	e->expires = op_current_time() + RDNS_CACHE_TTL;

	op_dictionary_add(rdns_cache, e->ip, e);
	op_dlinkAddTail(e, &e->node, &rdns_cache_list);
}

/* ---- DNSBL cache ------------------------------------------------------- */

static dnsbl_cache_t *
dnsbl_cache_get(const char *ip)
{
	dnsbl_cache_t *e = op_dictionary_retrieve(dnsbl_cache, ip);

	if(e == NULL)
		return NULL;

	if(e->expires < op_current_time())
	{
		op_dlinkDelete(&e->node, &dnsbl_cache_list);
		op_dictionary_delete(dnsbl_cache, e->ip);
		op_free(e);
		return NULL;
	}

	return e;
}

static void
dnsbl_cache_put(const char *ip, bool blocked, const char *bl_host, const char *reason)
{
	dnsbl_cache_t *e = op_dictionary_retrieve(dnsbl_cache, ip);

	if(e != NULL)
	{
		op_dlinkDelete(&e->node, &dnsbl_cache_list);
		op_dictionary_delete(dnsbl_cache, e->ip);
		op_free(e);
	}
	else if((size_t)op_dlink_list_length(&dnsbl_cache_list) >= DNSBL_CACHE_MAX)
	{
		dnsbl_cache_t *oldest = dnsbl_cache_list.head->data;
		op_dlinkDelete(&oldest->node, &dnsbl_cache_list);
		op_dictionary_delete(dnsbl_cache, oldest->ip);
		op_free(oldest);
	}

	e = op_malloc(sizeof(*e));
	op_strlcpy(e->ip, ip, sizeof(e->ip));
	e->blocked = blocked;
	op_strlcpy(e->bl_host, bl_host ? bl_host : "", sizeof(e->bl_host));
	op_strlcpy(e->reason, reason ? reason : "", sizeof(e->reason));
	e->expires = op_current_time() + DNSBL_CACHE_TTL;

	op_dictionary_add(dnsbl_cache, e->ip, e);
	op_dlinkAddTail(e, &e->node, &dnsbl_cache_list);
}

/* =========================================================================
 * DNSBL entry management
 * ======================================================================= */

static dnsbl_entry_t *
find_dnsbl(const char *host)
{
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, dnsbl_list.head)
	{
		dnsbl_entry_t *bl = ptr->data;
		if(!strcasecmp(bl->host, host))
			return bl;
	}

	return NULL;
}

static void
unref_dnsbl(dnsbl_entry_t *bl)
{
	bl->refcount--;
	if(bl->deleted && bl->refcount <= 0)
	{
		op_dlink_node *ptr, *nptr;

		OP_DLINK_FOREACH_SAFE(ptr, nptr, bl->filters.head)
		{
			op_dlinkDelete(ptr, &bl->filters);
			/* op_dlink_node is embedded inside dnsbl_filter_t; freeing
			 * ptr->data (the struct) also frees the embedded node.
			 * Do NOT call op_free(ptr) — it is an interior pointer. */
			op_free(ptr->data);
		}

		op_dlinkFindDestroy(bl, &dnsbl_list);
		op_free(bl);
	}
}

static bool
dnsbl_check_reply(dnsbl_entry_t *bl, const char *ipaddr)
{
	op_dlink_node *ptr;

	/* No filters — any reply is a match */
	if(!op_dlink_list_length(&bl->filters))
		return true;

	const char *lastoctet = strrchr(ipaddr, '.');
	if(lastoctet == NULL || *(++lastoctet) == '\0')
	{
		if(bl->lastwarning + DNSBL_WARN_SECS < op_current_time())
		{
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
				"Garbage reply from DNSBL %s: %s", bl->host, ipaddr);
			bl->lastwarning = op_current_time();
		}
		return false;
	}

	OP_DLINK_FOREACH(ptr, bl->filters.head)
	{
		dnsbl_filter_t *filter = ptr->data;
		const char *cmp = (filter->type == FILTER_ALL) ? ipaddr : lastoctet;

		if(!strcmp(cmp, filter->filter))
			return true;
	}

	return false;
}

/* =========================================================================
 * DNSBL DNS callback
 * ======================================================================= */

static void
dnsbl_dns_callback(const char *result, int status, int aftype, void *data)
{
	struct dnsbl_query *q = data;
	struct client_auth_state *state = q->state;
	dnsbl_entry_t *bl = q->bl;

	(void)aftype;

	/* Client may have already disconnected */
	if(state == NULL)
	{
		unref_dnsbl(bl);
		op_free(q);
		return;
	}

	if(status && result != NULL && strcmp(result, "FAILED") != 0
	   && dnsbl_check_reply(bl, result))
	{
		/* Hit — block this client */
		bl->hits++;

		/* Also update the public stats entry so STATS d shows correct counts */
		if(dnsbl_stats != NULL)
		{
			struct DNSBLEntryStats *st =
			    op_dictionary_retrieve(dnsbl_stats, bl->host);
			if(st != NULL)
				st->hits++;
		}

		dnsbl_cache_put(state->client_p->sockhost, true, bl->host, bl->reason);

		state->dnsbl_blocked = true;
		op_strlcpy(state->dnsbl_bl_host, bl->host, sizeof(state->dnsbl_bl_host));
		op_strlcpy(state->dnsbl_reason, bl->reason, sizeof(state->dnsbl_reason));
	}

	/* Remove this query from the pending list */
	op_dlinkDelete(&q->node, &state->dnsbl_queries);
	unref_dnsbl(bl);
	op_free(q);

	if(op_dlink_list_length(&state->dnsbl_queries) == 0)
	{
		if(!state->dnsbl_blocked)
			dnsbl_cache_put(state->client_p->sockhost, false, NULL, NULL);

		state->dnsbl_done = true;
		check_auth_complete(state);
	}
}

/* =========================================================================
 * rDNS callback
 * ======================================================================= */

static void
rdns_callback(const char *result, int status, int aftype, void *data)
{
	struct client_auth_state *state = data;

	(void)aftype;

	state->rdns_query_id = 0;

	if(status && result != NULL && strcmp(result, "FAILED") != 0
	   && strlen(result) <= HOSTLEN)
	{
		op_strlcpy(state->resolved_host, result, sizeof(state->resolved_host));
		rdns_cache_put(state->client_p->sockhost, result);
		sendto_one_notice(state->client_p,
		    ":*** Found your hostname: %s", result);
	}
	else
	{
		/* Failed — use the raw IP */
		op_strlcpy(state->resolved_host, state->client_p->sockhost,
		           sizeof(state->resolved_host));
		rdns_cache_put(state->client_p->sockhost, NULL);
		sendto_one_notice(state->client_p,
		    ":*** Couldn't look up your hostname");
	}

	state->rdns_done = true;
	check_auth_complete(state);
}

/* =========================================================================
 * Auth completion
 * ======================================================================= */

static void
authd_read_client(struct Client *client_p)
{
	op_dlinkAddTail(client_p, &client_p->node, &global_client_list);
	read_packet(client_p->localClient->F, client_p);
}

static void
check_auth_complete(struct client_auth_state *state)
{
	if(!state->rdns_done || !state->dnsbl_done)
		return;  /* still waiting */

	struct Client *client_p = state->client_p;

	if(state->dnsbl_blocked)
	{
		authd_reject_client(client_p, "*", state->resolved_host,
		                    'B', state->dnsbl_bl_host, state->dnsbl_reason);
	}
	else
	{
		authd_accept_client(client_p, "*", state->resolved_host);
	}

	client_auth_free(state);
}

static void
client_auth_free(struct client_auth_state *state)
{
	op_dlink_node *ptr, *nptr;

	/* Mark all in-flight DNSBL queries as orphaned (state=NULL) so
	 * their callbacks do nothing when they eventually fire. */
	OP_DLINK_FOREACH_SAFE(ptr, nptr, state->dnsbl_queries.head)
	{
		struct dnsbl_query *q = ptr->data;
		q->state = NULL;
	}

	op_dictionary_delete(pending_auth,
	    state->client_p);
	op_free(state);
}

/* =========================================================================
 * Internal accept / reject helpers
 * ======================================================================= */

static inline void
authd_decide_client(struct Client *client_p,
                    const char *ident, const char *host,
                    bool accept, char cause,
                    const char *data, const char *reason)
{
	if(client_p->preClient == NULL || client_p->preClient->auth.cid == 0)
		return;

	/* ident is always "*" since identd is gone */
	(void)ident;

	if(host != NULL && *host != '*' && *host != '\0')
		op_strlcpy(client_p->host, host, sizeof(client_p->host));

	client_p->preClient->auth.accepted = accept;
	client_p->preClient->auth.cause    = cause;
	client_p->preClient->auth.data     = (data   ? op_strdup(data)   : NULL);
	client_p->preClient->auth.reason   = (reason ? op_strdup(reason) : NULL);
	client_p->preClient->auth.cid      = 0;
	client_p->preClient->auth.flags   |= AUTHC_F_COMPLETE;

	if(!(client_p->preClient->auth.flags & AUTHC_F_DEFERRED))
		authd_read_client(client_p);
}

void
authd_accept_client(struct Client *client_p, const char *ident, const char *host)
{
	authd_decide_client(client_p, ident, host, true, '\0', NULL, NULL);
}

void
authd_reject_client(struct Client *client_p,
                    const char *ident, const char *host,
                    char cause, const char *data, const char *reason)
{
	authd_decide_client(client_p, ident, host, false, cause, data, reason);
}

/* =========================================================================
 * Public auth initiation / cancellation
 * ======================================================================= */

/*
 * authd_initiate_client — begin auth for a newly accepted connection.
 *
 * If disable_auth=yes, accept immediately.  Otherwise start rDNS and
 * DNSBL checks in parallel.  defer=true means we are still waiting for
 * the TLS handshake; don't start reading until authd_deferred_client().
 */
void
authd_initiate_client(struct Client *client_p, bool defer)
{
	if(client_p->preClient == NULL || client_p->preClient->auth.cid != 0)
		return;

	if(auth_disabled)
	{
		if(defer)
			client_p->preClient->auth.flags |= AUTHC_F_DEFERRED;

		client_p->preClient->auth.accepted  = true;
		client_p->preClient->auth.flags    |= AUTHC_F_COMPLETE;

		if(!(client_p->preClient->auth.flags & AUTHC_F_DEFERRED))
			authd_read_client(client_p);

		return;
	}

	/* Assign a non-zero sentinel so the s_user.c "waiting on auth"
	 * guard blocks registration until we call authd_accept/reject. */
	client_p->preClient->auth.cid     = 1;
	client_p->preClient->auth.timeout = op_current_time()
	                                   + ConfigFileEntry.connect_timeout + 10;

	if(defer)
		client_p->preClient->auth.flags |= AUTHC_F_DEFERRED;

	/* Allocate per-client auth state */
	struct client_auth_state *state = op_malloc(sizeof(*state));
	memset(state, 0, sizeof(*state));
	state->client_p = client_p;

	/* Default resolved host is the raw IP */
	op_strlcpy(state->resolved_host, client_p->sockhost,
	           sizeof(state->resolved_host));

	op_dictionary_add(pending_auth,
	    client_p, state);

	/* ---- rDNS ---------------------------------------------------------- */

	if(rdns_enabled)
	{
		const char *ip = client_p->sockhost;

		/* Fast path: serve from cache */
		const rdns_cache_t *cached = rdns_cache_get(ip);
		if(cached != NULL)
		{
			if(cached->hostname[0] != '\0')
				op_strlcpy(state->resolved_host, cached->hostname,
				           sizeof(state->resolved_host));
			state->rdns_done = true;
		}
		else
		{
			int aftype = strchr(ip, ':') ? AF_INET6 : AF_INET;
			sendto_one_notice(client_p,
			    ":*** Looking up your hostname...");
			state->rdns_query_id = lookup_ip(ip, aftype, rdns_callback, state);
			if(state->rdns_query_id == 0)
				state->rdns_done = true; /* lookup_ip failed */
		}
	}
	else
	{
		state->rdns_done = true;
	}

	/* ---- DNSBL --------------------------------------------------------- */

	if(op_dlink_list_length(&dnsbl_list) == 0)
	{
		state->dnsbl_done = true;
	}
	else
	{
		const char *ip = client_p->sockhost;
		const dnsbl_cache_t *cached = dnsbl_cache_get(ip);

		if(cached != NULL)
		{
			if(cached->blocked)
			{
				state->dnsbl_blocked = true;
				op_strlcpy(state->dnsbl_bl_host, cached->bl_host,
				           sizeof(state->dnsbl_bl_host));
				op_strlcpy(state->dnsbl_reason, cached->reason,
				           sizeof(state->dnsbl_reason));
			}
			state->dnsbl_done = true;
		}
		else
		{
			int aftype = strchr(ip, ':') ? AF_INET6 : AF_INET;
			int iptype  = (aftype == AF_INET6) ? IPTYPE_IPV6 : IPTYPE_IPV4;
			op_dlink_node *ptr;

			OP_DLINK_FOREACH(ptr, dnsbl_list.head)
			{
				dnsbl_entry_t *bl = ptr->data;

				if(bl->deleted || !(bl->iptype & iptype))
					continue;

				/* Build "reversed-ip.dnsbl-host" query */
				char buf[IRCD_RES_HOSTLEN + 1];
				build_rdns(buf, sizeof(buf),
				           &client_p->localClient->ip, bl->host);

				struct dnsbl_query *q = op_malloc(sizeof(*q));
				q->state    = state;
				q->bl       = bl;
				bl->refcount++;
				q->query_id = lookup_hostname(buf, AF_INET,
				                              dnsbl_dns_callback, q);
				op_dlinkAddTail(q, &q->node, &state->dnsbl_queries);
			}

			if(op_dlink_list_length(&state->dnsbl_queries) == 0)
				state->dnsbl_done = true;
		}
	}

	/* If both checks are already done (e.g. everything cached), fire now */
	check_auth_complete(state);
}

/*
 * authd_deferred_client — TLS handshake completed; resume auth flow.
 */
void
authd_deferred_client(struct Client *client_p)
{
	client_p->preClient->auth.flags &= ~AUTHC_F_DEFERRED;
	if(client_p->preClient->auth.flags & AUTHC_F_COMPLETE)
		authd_read_client(client_p);
}

/*
 * authd_abort_client — client disconnected before auth completed.
 * Cancel any pending DNS queries and clean up.
 */
void
authd_abort_client(struct Client *client_p)
{
	if(client_p == NULL || client_p->preClient == NULL)
		return;

	struct client_auth_state *state = op_dictionary_retrieve(
	    pending_auth, client_p);

	if(state == NULL)
		return;

	/* Cancel rDNS query */
	if(state->rdns_query_id != 0)
	{
		cancel_lookup(state->rdns_query_id);
		state->rdns_query_id = 0;
	}

	/* Cancel DNSBL queries */
	op_dlink_node *ptr, *nptr;

	OP_DLINK_FOREACH_SAFE(ptr, nptr, state->dnsbl_queries.head)
	{
		struct dnsbl_query *q = ptr->data;
		cancel_lookup(q->query_id);
		q->state = NULL;  /* orphan: callback will no-op */
		op_dlinkDelete(ptr, &state->dnsbl_queries);
		unref_dnsbl(q->bl);
		op_free(q);
	}

	client_auth_free(state);

	client_p->preClient->auth.accepted = true;
	client_p->preClient->auth.cid      = 0;
}

/* =========================================================================
 * DNSBL public management API (called from newconf.c)
 * ======================================================================= */

void
add_dnsbl_entry(const char *host, const char *reason,
                uint8_t iptype, op_dlink_list *filters)
{
	/* Stats tracking */
	if(dnsbl_stats == NULL)
		dnsbl_stats = op_dictionary_create("dnsbl statistics", op_dict_strcasecmp);

	struct DNSBLEntryStats *stats = op_malloc(sizeof(*stats));
	stats->host   = op_strdup(host);
	stats->iptype = iptype;
	stats->hits   = 0;
	op_dictionary_add(dnsbl_stats, stats->host, stats);

	/* Main DNSBL entry */
	dnsbl_entry_t *bl = find_dnsbl(host);

	if(bl == NULL)
	{
		bl = op_malloc(sizeof(*bl));
		memset(bl, 0, sizeof(*bl));
		op_dlinkAddAlloc(bl, &dnsbl_list);
	}
	else
	{
		bl->deleted = false;
	}

	op_strlcpy(bl->host,   host,   sizeof(bl->host));
	op_strlcpy(bl->reason, reason, sizeof(bl->reason));
	bl->iptype = iptype;

	/* Move filters into the entry's list */
	if(filters != NULL)
	{
		op_dlink_node *ptr;

		OP_DLINK_FOREACH(ptr, filters->head)
		{
			char *fstr = ptr->data;
			dnsbl_filter_t *f = op_malloc(sizeof(*f));

			/* Determine filter type from content */
			f->type = strchr(fstr, '.') ? FILTER_ALL : FILTER_LAST;
			op_strlcpy(f->filter, fstr, sizeof(f->filter));
			op_dlinkAddTail(f, &f->node, &bl->filters);
		}
	}
}

void
del_dnsbl_entry(const char *host)
{
	if(dnsbl_stats != NULL)
	{
		struct DNSBLEntryStats *stats = op_dictionary_retrieve(dnsbl_stats, host);
		if(stats != NULL)
		{
			op_dictionary_delete(dnsbl_stats, host);
			op_free(stats->host);
			op_free(stats);
		}
	}

	dnsbl_entry_t *bl = find_dnsbl(host);
	if(bl == NULL)
		return;

	if(bl->refcount > 0)
		bl->deleted = true;
	else
	{
		op_dlink_node *fptr, *fnptr;
		OP_DLINK_FOREACH_SAFE(fptr, fnptr, bl->filters.head)
		{
			op_dlinkDelete(fptr, &bl->filters);
			op_free(fptr->data);
		}
		op_dlinkFindDestroy(bl, &dnsbl_list);
		op_free(bl);
	}
}

static void
dnsbl_stats_del_elem(op_dictionary_element *delem, void *unused)
{
	struct DNSBLEntryStats *stats = delem->data;
	(void)unused;
	op_free(stats->host);
	op_free(stats);
}

void
del_dnsbl_entry_all(void)
{
	if(dnsbl_stats != NULL)
	{
		op_dictionary_destroy(dnsbl_stats, dnsbl_stats_del_elem, NULL);
		dnsbl_stats = NULL;
	}

	op_dlink_node *ptr, *nptr;

	OP_DLINK_FOREACH_SAFE(ptr, nptr, dnsbl_list.head)
	{
		dnsbl_entry_t *bl = ptr->data;
		if(bl->refcount > 0)
			bl->deleted = true;
		else
		{
			op_dlink_node *fptr, *fnptr;
			OP_DLINK_FOREACH_SAFE(fptr, fnptr, bl->filters.head)
			{
				op_dlinkDelete(fptr, &bl->filters);
				op_free(fptr->data);
			}
			op_dlinkDelete(ptr, &dnsbl_list);
			op_free(bl);
		}
	}
}

/* =========================================================================
 * Configuration / lifecycle
 * ======================================================================= */

void
rdns_check_enable(bool enabled)
{
	rdns_enabled = enabled;
}

void
flush_rdns_cache(void)
{
	op_dlink_node *ptr, *next;

	OP_DLINK_FOREACH_SAFE(ptr, next, rdns_cache_list.head)
	{
		rdns_cache_t *e = ptr->data;
		op_dlinkDelete(&e->node, &rdns_cache_list);
		op_dictionary_delete(rdns_cache, e->ip);
		op_free(e);
	}
}

/*
 * configure_authd — apply current configuration settings.
 * Called at startup (from ircd.c) and on rehash (from s_conf.c).
 */
void
configure_authd(void)
{
	rdns_check_enable(ConfigFileEntry.rdns_lookups);
	auth_disabled = (bool)ConfigFileEntry.disable_auth;
}

/*
 * expire_auth_timeout — periodic event (every 5 s) that force-accepts any
 * client whose auth has been pending longer than connect_timeout + 10 s.
 *
 * Without this, unreachable IPs (e.g. spoofed PROXY header addresses) would
 * hang indefinitely waiting for a DNS reply that never arrives.
 */
static void
expire_auth_timeout(void *unused)
{
	(void)unused;

	if(pending_auth == NULL)
		return;

	/* Collect timed-out clients first to avoid mutating the dict while
	 * iterating over it (authd_accept_client deletes the entry). */
	op_dlink_list expired;
	memset(&expired, 0, sizeof(expired));

	op_dictionary_iter iter;
	struct client_auth_state *state;
	OP_DICTIONARY_FOREACH(state, &iter, pending_auth)
	{
		if(state->client_p->preClient == NULL)
			continue;
		if(op_current_time() >= state->client_p->preClient->auth.timeout)
			op_dlinkAddAlloc(state->client_p, &expired);
	}

	op_dlink_node *ptr, *nptr;
	OP_DLINK_FOREACH_SAFE(ptr, nptr, expired.head)
	{
		struct Client *client_p = ptr->data;
		op_dlinkDestroy(ptr, &expired);
		/* Only accept if still pending (guard against double-fire) */
		if(client_p->preClient != NULL && client_p->preClient->auth.cid != 0)
			authd_accept_client(client_p, "*", client_p->sockhost);
	}
}

/*
 * init_authd — initialise the in-process auth subsystem.
 *
 * Note: configure_authd() is intentionally NOT called here.
 * At this point in the startup sequence (ircd.c:init_authd → ircd.c:867)
 * the config has not been parsed yet, so ConfigFileEntry values are still
 * at their zero-init defaults.  configure_authd() is called explicitly by
 * ircd.c after read_conf_files(true) completes (ircd.c:962), and by
 * rehash() after read_conf_files(false) completes (s_conf.c:802).
 * Calling it here with stale values would latch the wrong rdns_enabled /
 * auth_disabled state for the startup window.
 */
void
init_authd(void)
{
	/* Initialise caches and dictionaries */
	pending_auth     = op_dictionary_create("pending auth", ptrcmp);
	rdns_cache       = op_dictionary_create("rdns cache",   op_dict_strcasecmp);
	dnsbl_cache      = op_dictionary_create("dnsbl cache",  op_dict_strcasecmp);

	op_event_addish("expire_auth_timeout", expire_auth_timeout, NULL, 5);
}

/* =========================================================================
 * Stub functions for removed features (OPM, authd subprocess management)
 * These keep newconf.c and other callers compiling without changes.
 * ======================================================================= */

bool set_authd_timeout(const char *key, int timeout) { (void)key; (void)timeout; return true; }
void restart_authd(void) {}
void rehash_authd(void)  {}
void check_authd(void)   {}
void opm_check_enable(bool enabled) { (void)enabled; }

void conf_create_opm_listener(const char *ip, uint16_t port) { (void)ip; (void)port; }
void create_opm_listener(const char *ip, uint16_t port)      { (void)ip; (void)port; }
void conf_create_opm_proxy_scanner(const char *type, uint16_t port) { (void)type; (void)port; }
void create_opm_proxy_scanner(const char *type, uint16_t port)      { (void)type; (void)port; }
void delete_opm_proxy_scanner(const char *type, uint16_t port)      { (void)type; (void)port; }
void delete_opm_proxy_scanner_all(void) {}
void delete_opm_listener_all(void) {}
