/* authd/providers/dnsbl.c - DNSBL lookup provider for authd
 * Copyright (c) 2006-2011 charybdis development team
 * Copyright (c) 2016 Elizabeth Myers <elizabeth@interlinked.me>
 * Copyright (c) 2024 ophion contributors
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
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

/* Originally written for charybdis circa 2006 (by nenolod?).
 * Tweaked for authd. Some functions and structs renamed. Public/private
 * interfaces have been shifted around. Some code has been cleaned up too.
 * -- Elizafox 24 March 2016
 */

#include "authd.h"
#include "defaults.h"
#include "provider.h"
#include "notice.h"
#include "stdinc.h"
#include "dns.h"

#define SELF_PID (dnsbl_provider.id)

/* ---------- constants --------------------------------------------------- */

/* DNSBL result cache: maps client IP → pass/block outcome.
 * Avoids repeating DNS lookups for IPs seen recently. */
#define DNSBL_CACHE_TTL       60	/* seconds before a cache entry expires */
#define DNSBL_CACHE_MAX     4096	/* max entries; evict oldest beyond this */
#define DNSBL_WARN_RATE_SECS 3600	/* minimum gap between garbage-reply warnings */

/* dnsbl accepted IP types */
#define IPTYPE_IPV4	1
#define IPTYPE_IPV6	2

/* ---------- types ------------------------------------------------------- */

typedef enum
{
	FILTER_ALL  = 1,
	FILTER_LAST = 2,
} filter_t;

typedef struct
{
	char ip[HOSTIPLEN + 1];			/* key — owned by entry */
	bool blocked;				/* true if this IP was rejected */
	char bl_host[IRCD_RES_HOSTLEN + 1];	/* DNSBL that blocked it */
	char reason[BUFSIZE];			/* rejection reason template */
	time_t expires;
	op_dlink_node node;
} dnsbl_cache_entry_t;

/* A configured DNSBL */
typedef struct
{
	char host[IRCD_RES_HOSTLEN + 1];
	char reason[BUFSIZE];		/* Reason template (ircd fills in the blanks) */
	uint8_t iptype;			/* IP types supported */
	op_dlink_list filters;		/* Filters for queries */

	bool delete;			/* If true, delete when no clients remain */
	int refcount;			/* Removed when 0 and delete is set */
	unsigned int hits;

	time_t lastwarning;		/* Last warning about garbage replies sent */
} dnsbl_t;

/* A lookup in progress for a particular DNSBL for a particular client */
typedef struct
{
	dnsbl_t *bl;			/* dnsbl being checked */
	struct auth_client *auth;	/* Client */
	struct dns_query *query;	/* DNS query pointer */

	op_dlink_node node;
} dnsbl_lookup_t;

/* A dnsbl filter */
typedef struct
{
	filter_t type;			/* Type of filter */
	char filter[HOSTIPLEN];		/* The filter string */

	op_dlink_node node;
} dnsbl_filter_t;

/* Per-client dnsbl state */
typedef struct
{
	bool started;
	op_dlink_list queries;		/* dnsbl queries in flight */
} dnsbl_user_t;

/* ---------- forward declarations ---------------------------------------- */

static void dnsbls_destroy(void);

static bool dnsbls_start(struct auth_client *);
static inline void dnsbls_generic_cancel(struct auth_client *, const char *);
static void dnsbls_timeout(struct auth_client *);
static void dnsbls_cancel(struct auth_client *);
static void dnsbls_cancel_none(struct auth_client *);

static void unref_dnsbl(dnsbl_t *);
static dnsbl_t *new_dnsbl(const char *, const char *, uint8_t, op_dlink_list *);
static dnsbl_t *find_dnsbl(const char *);
static bool dnsbl_check_reply(dnsbl_lookup_t *, const char *);
static void dnsbl_dns_callback(const char *, bool, query_type, void *);
static void initiate_dnsbl_dnsquery(dnsbl_t *, struct auth_client *);

/* ---------- state ------------------------------------------------------- */

static op_dlink_list dnsbl_list = { NULL, NULL, 0 };
static int dnsbl_timeout = DNSBL_TIMEOUT_DEFAULT;

static op_dictionary *dnsbl_cache;
static op_dlink_list  dnsbl_cache_list;

/* ---------- cache helpers ------------------------------------------------ */

static dnsbl_cache_entry_t *
dnsbl_cache_get(const char *ip)
{
	dnsbl_cache_entry_t *entry = op_dictionary_retrieve(dnsbl_cache, ip);

	if(entry == NULL)
		return NULL;

	if(entry->expires < op_current_time())
	{
		op_dlinkDelete(&entry->node, &dnsbl_cache_list);
		op_dictionary_delete(dnsbl_cache, entry->ip);
		op_free(entry);
		return NULL;
	}

	return entry;
}

static void
dnsbl_cache_put(const char *ip, bool blocked, const char *bl_host, const char *reason)
{
	/* Replace existing entry if present */
	dnsbl_cache_entry_t *entry = op_dictionary_retrieve(dnsbl_cache, ip);

	if(entry != NULL)
	{
		op_dlinkDelete(&entry->node, &dnsbl_cache_list);
		op_dictionary_delete(dnsbl_cache, entry->ip);
		op_free(entry);
	}
	else if(op_dlink_list_length(&dnsbl_cache_list) >= DNSBL_CACHE_MAX)
	{
		dnsbl_cache_entry_t *oldest = dnsbl_cache_list.head->data;
		op_dlinkDelete(&oldest->node, &dnsbl_cache_list);
		op_dictionary_delete(dnsbl_cache, oldest->ip);
		op_free(oldest);
	}

	entry = op_malloc(sizeof(dnsbl_cache_entry_t));
	op_strlcpy(entry->ip, ip, sizeof(entry->ip));
	entry->blocked = blocked;

	if(bl_host != NULL)
		op_strlcpy(entry->bl_host, bl_host, sizeof(entry->bl_host));
	else
		entry->bl_host[0] = '\0';

	if(reason != NULL)
		op_strlcpy(entry->reason, reason, sizeof(entry->reason));
	else
		entry->reason[0] = '\0';

	entry->expires = op_current_time() + DNSBL_CACHE_TTL;

	op_dictionary_add(dnsbl_cache, entry->ip, entry);
	op_dlinkAddTail(entry, &entry->node, &dnsbl_cache_list);
}

/* ---------- dnsbl management -------------------------------------------- */

static void
unref_dnsbl(dnsbl_t *bl)
{
	op_dlink_node *ptr, *nptr;

	bl->refcount--;
	if(bl->delete && bl->refcount <= 0)
	{
		OP_DLINK_FOREACH_SAFE(ptr, nptr, bl->filters.head)
		{
			op_dlinkDelete(ptr, &bl->filters);
			op_free(ptr);
		}

		op_dlinkFindDestroy(bl, &dnsbl_list);
		op_free(bl);
	}
}

static dnsbl_t *
new_dnsbl(const char *name, const char *reason, uint8_t iptype, op_dlink_list *filters)
{
	if(name == NULL || reason == NULL || iptype == 0)
		return NULL;

	dnsbl_t *bl = find_dnsbl(name);

	if(bl == NULL)
	{
		bl = op_malloc(sizeof(dnsbl_t));
		op_dlinkAddAlloc(bl, &dnsbl_list);
	}
	else
		bl->delete = false;

	op_strlcpy(bl->host, name, IRCD_RES_HOSTLEN + 1);
	op_strlcpy(bl->reason, reason, BUFSIZE);
	bl->iptype = iptype;

	op_dlinkMoveList(filters, &bl->filters);

	bl->lastwarning = 0;

	return bl;
}

static dnsbl_t *
find_dnsbl(const char *name)
{
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, dnsbl_list.head)
	{
		dnsbl_t *bl = ptr->data;

		if(!strcasecmp(bl->host, name))
			return bl;
	}

	return NULL;
}

static inline bool
dnsbl_check_reply(dnsbl_lookup_t *bllookup, const char *ipaddr)
{
	dnsbl_t *bl = bllookup->bl;
	op_dlink_node *ptr;

	/* No filters and entry found — positive match */
	if(!op_dlink_list_length(&bl->filters))
		return true;

	/* Below will likely need updating if IPv6 address replies are sent back */
	const char *lastoctet;

	if((lastoctet = strrchr(ipaddr, '.')) == NULL || *(++lastoctet) == '\0')
		goto blwarn;

	OP_DLINK_FOREACH(ptr, bl->filters.head)
	{
		dnsbl_filter_t *filter = ptr->data;
		const char *cmpstr;

		if(filter->type == FILTER_ALL)
			cmpstr = ipaddr;
		else if(filter->type == FILTER_LAST)
			cmpstr = lastoctet;
		else
		{
			warn_opers(L_CRIT, "dnsbl: unknown filter type for %s: %d",
				bl->host, filter->type);
			exit(EX_PROVIDER_ERROR);
		}

		if(strcmp(cmpstr, filter->filter) == 0)
			/* Match! */
			return true;
	}

	return false;

blwarn:
	if(bl->lastwarning + DNSBL_WARN_RATE_SECS < op_current_time())
	{
		warn_opers(L_WARN, "Garbage/undecipherable reply from dnsbl %s (reply %s)",
			bl->host, ipaddr);
		bl->lastwarning = op_current_time();
	}

	return false;
}

static void
dnsbl_dns_callback(const char *result, bool status, query_type type, void *data)
{
	dnsbl_lookup_t *bllookup = data;

	lop_assert(bllookup != NULL);
	lop_assert(bllookup->auth != NULL);

	dnsbl_t *bl = bllookup->bl;
	struct auth_client *auth = bllookup->auth;
	dnsbl_user_t *bluser = get_provider_data(auth, SELF_PID);

	if(bluser == NULL)
		return;

	if(result != NULL && status && dnsbl_check_reply(bllookup, result))
	{
		/* Match found — cache the block and reject */
		bl->hits++;
		dnsbl_cache_put(auth->c_ip, true, bl->host, bl->reason);
		reject_client(auth, SELF_PID, bl->host, bl->reason);
		dnsbls_cancel(auth);
		return;
	}

	unref_dnsbl(bl);
	cancel_query(bllookup->query);	/* Ignore future responses */
	op_dlinkDelete(&bllookup->node, &bluser->queries);
	op_free(bllookup);

	if(!op_dlink_list_length(&bluser->queries))
	{
		/* All DNSBLs checked, IP is clean — cache the pass */
		dnsbl_cache_put(auth->c_ip, false, NULL, NULL);
		op_free(bluser);
		set_provider_data(auth, SELF_PID, NULL);
		set_provider_timeout_absolute(auth, SELF_PID, 0);
		provider_done(auth, SELF_PID);

		auth_client_unref(auth);
	}
}

static void
initiate_dnsbl_dnsquery(dnsbl_t *bl, struct auth_client *auth)
{
	dnsbl_user_t *bluser = get_provider_data(auth, SELF_PID);
	char buf[IRCD_RES_HOSTLEN + 1];

	int aftype = GET_SS_FAMILY(&auth->c_addr);

	if((aftype == AF_INET  && (bl->iptype & IPTYPE_IPV4) == 0) ||
	   (aftype == AF_INET6 && (bl->iptype & IPTYPE_IPV6) == 0))
		/* Wrong DNSBL type for this address family */
		return;

	dnsbl_lookup_t *bllookup = op_malloc(sizeof(dnsbl_lookup_t));
	bllookup->bl   = bl;
	bllookup->auth = auth;

	build_rdns(buf, sizeof(buf), &auth->c_addr, bl->host);
	bllookup->query = lookup_ip(buf, AF_INET, dnsbl_dns_callback, bllookup);

	op_dlinkAdd(bllookup, &bllookup->node, &bluser->queries);
	bl->refcount++;
}

static inline bool
lookup_all_dnsbls(struct auth_client *auth)
{
	dnsbl_user_t *bluser = get_provider_data(auth, SELF_PID);
	op_dlink_node *ptr;
	int iptype;

	if(GET_SS_FAMILY(&auth->c_addr) == AF_INET)
		iptype = IPTYPE_IPV4;
	else if(GET_SS_FAMILY(&auth->c_addr) == AF_INET6)
		iptype = IPTYPE_IPV6;
	else
		return false;

	bluser->started = true;

	OP_DLINK_FOREACH(ptr, dnsbl_list.head)
	{
		dnsbl_t *bl = ptr->data;

		if(!bl->delete && (bl->iptype & iptype))
			initiate_dnsbl_dnsquery(bl, auth);
	}

	if(!op_dlink_list_length(&bluser->queries))
		/* Nothing checked */
		return false;

	set_provider_timeout_relative(auth, SELF_PID, dnsbl_timeout);

	return true;
}

static inline void
delete_dnsbl(dnsbl_t *bl)
{
	if(bl->refcount > 0)
		bl->delete = true;
	else
	{
		op_dlinkFindDestroy(bl, &dnsbl_list);
		op_free(bl);
	}
}

static void
delete_all_dnsbls(void)
{
	op_dlink_node *ptr, *nptr;

	OP_DLINK_FOREACH_SAFE(ptr, nptr, dnsbl_list.head)
	{
		delete_dnsbl(ptr->data);
	}
}

/* ---------- provider lifecycle ------------------------------------------ */

static bool
dnsbls_start(struct auth_client *auth)
{
	lop_assert(get_provider_data(auth, SELF_PID) == NULL);

	if(!op_dlink_list_length(&dnsbl_list))
	{
		/* Nothing to do */
		provider_done(auth, SELF_PID);
		return true;
	}

	/* Fast path: serve from cache */
	const dnsbl_cache_entry_t *cached = dnsbl_cache_get(auth->c_ip);

	if(cached != NULL)
	{
		if(cached->blocked)
			reject_client(auth, SELF_PID, cached->bl_host, "%s", cached->reason);
		else
			provider_done(auth, SELF_PID);
		return !cached->blocked;
	}

	auth_client_ref(auth);

	set_provider_data(auth, SELF_PID, op_malloc(sizeof(dnsbl_user_t)));

	if(run_after_provider(auth, "rdns"))
	{
		/* Start the lookup if rdns is finished, or not loaded */
		if(!lookup_all_dnsbls(auth))
		{
			dnsbls_cancel_none(auth);
			return true;
		}
	}

	return true;
}

/* Called each time another provider completes while dnsbl is still running */
static void
dnsbls_initiate(struct auth_client *auth, uint32_t provider)
{
	dnsbl_user_t *bluser = get_provider_data(auth, SELF_PID);

	lop_assert(provider != SELF_PID);
	lop_assert(!is_provider_done(auth, SELF_PID));
	lop_assert(op_dlink_list_length(&dnsbl_list) > 0);

	if(bluser == NULL || bluser->started)
		return;

	if(run_after_provider(auth, "rdns"))
	{
		/* Start the lookup if rdns is finished, or not loaded */
		if(!lookup_all_dnsbls(auth))
			dnsbls_cancel_none(auth);
	}
}

static inline void
dnsbls_generic_cancel(struct auth_client *auth, const char *message)
{
	dnsbl_user_t *bluser = get_provider_data(auth, SELF_PID);

	if(bluser == NULL)
		return;

	if(op_dlink_list_length(&bluser->queries))
	{
		op_dlink_node *ptr, *nptr;

		notice_client(auth->cid, message);

		OP_DLINK_FOREACH_SAFE(ptr, nptr, bluser->queries.head)
		{
			dnsbl_lookup_t *bllookup = ptr->data;

			cancel_query(bllookup->query);
			unref_dnsbl(bllookup->bl);

			op_dlinkDelete(&bllookup->node, &bluser->queries);
			op_free(bllookup);
		}
	}

	op_free(bluser);
	set_provider_data(auth, SELF_PID, NULL);
	set_provider_timeout_absolute(auth, SELF_PID, 0);
	provider_done(auth, SELF_PID);

	auth_client_unref(auth);
}

static void
dnsbls_timeout(struct auth_client *auth)
{
	dnsbls_generic_cancel(auth, "*** No response from DNSBLs");
}

static void
dnsbls_cancel(struct auth_client *auth)
{
	dnsbls_generic_cancel(auth, "*** Aborting DNSBL checks");
}

static void
dnsbls_cancel_none(struct auth_client *auth)
{
	dnsbls_generic_cancel(auth, "*** Could not check DNSBLs");
}

static bool
dnsbls_init(void)
{
	dnsbl_cache = op_dictionary_create("dnsbl cache", op_dict_strcasecmp);
	return true;
}

static void
dnsbls_destroy(void)
{
	struct auth_client *auth;
	op_dictionary_iter iter;

	OP_DICTIONARY_FOREACH(auth, &iter, auth_clients)
	{
		dnsbls_cancel(auth);
		/* auth is now invalid as we have no reference */
	}

	delete_all_dnsbls();

	op_dlink_node *ptr, *nptr;

	OP_DLINK_FOREACH_SAFE(ptr, nptr, dnsbl_cache_list.head)
	{
		dnsbl_cache_entry_t *entry = ptr->data;
		op_dlinkDelete(ptr, &dnsbl_cache_list);
		op_free(entry);
	}

	op_dictionary_destroy(dnsbl_cache, NULL, NULL);
	dnsbl_cache = NULL;
}

/* ---------- config handlers --------------------------------------------- */

static void
add_conf_dnsbl(const char *key __unused, int parc __unused, const char **parv)
{
	op_dlink_list filters = { NULL, NULL, 0 };
	char *tmp;
	char *elemlist = op_strdup(parv[2]);

	if(*elemlist != '*')
	{
		for(char *elem = op_strtok_r(elemlist, ",", &tmp);
		    elem != NULL;
		    elem = op_strtok_r(NULL, ",", &tmp))
		{
			dnsbl_filter_t *filter = op_malloc(sizeof(dnsbl_filter_t));
			int dot_c = 0;
			filter_t type = FILTER_LAST;

			/* Validate filter and determine type */
			for(char *c = elem; *c != '\0'; c++)
			{
				if(*c == '.')
				{
					if(++dot_c > 3)
					{
						warn_opers(L_CRIT, "dnsbl: filter has too many octets");
						exit(EX_PROVIDER_ERROR);
					}

					type = FILTER_ALL;
				}
				else if(!isdigit(*c))
				{
					warn_opers(L_CRIT, "dnsbl: invalid character in filter: %c", *c);
					exit(EX_PROVIDER_ERROR);
				}
			}

			if(dot_c > 0 && dot_c < 3)
			{
				warn_opers(L_CRIT, "dnsbl: filter has insufficient octets");
				exit(EX_PROVIDER_ERROR);
			}

			filter->type = type;
			op_strlcpy(filter->filter, elem, sizeof(filter->filter));
			op_dlinkAdd(filter, &filter->node, &filters);
		}
	}

	op_free(elemlist);

	char *end;
	long val = strtol(parv[1], &end, 10);

	if(*end != '\0' || val < 0 || val > 3)
	{
		warn_opers(L_CRIT, "dnsbl: invalid iptype: %s", parv[1]);
		exit(EX_PROVIDER_ERROR);
	}

	if(new_dnsbl(parv[0], parv[3], (uint8_t)val, &filters) == NULL)
	{
		warn_opers(L_CRIT, "dnsbl: malformed dnsbl configuration");
		exit(EX_PROVIDER_ERROR);
	}
}

static void
del_conf_dnsbl(const char *key __unused, int parc __unused, const char **parv)
{
	dnsbl_t *bl = find_dnsbl(parv[0]);

	if(bl == NULL)
	{
		/* Not fatal for now */
		warn_opers(L_WARN, "dnsbl: tried to remove nonexistent dnsbl %s", parv[0]);
		return;
	}

	delete_dnsbl(bl);
}

static void
del_conf_dnsbl_all(const char *key __unused, int parc __unused, const char **parv __unused)
{
	delete_all_dnsbls();
}

static void
add_conf_dnsbl_timeout(const char *key __unused, int parc __unused, const char **parv)
{
	char *end;
	long timeout = strtol(parv[0], &end, 10);

	if(*end != '\0' || timeout < 0)
	{
		warn_opers(L_CRIT, "dnsbl: dnsbl_timeout is invalid (value: %s)", parv[0]);
		exit(EX_PROVIDER_ERROR);
	}

	dnsbl_timeout = (int)timeout;
}

/* ---------- provider registration --------------------------------------- */

struct auth_opts_handler dnsbl_options[] =
{
	{ "rbl",         4, add_conf_dnsbl         },
	{ "rbl_del",     1, del_conf_dnsbl         },
	{ "rbl_del_all", 0, del_conf_dnsbl_all     },
	{ "rbl_timeout", 1, add_conf_dnsbl_timeout },
	{ NULL, 0, NULL },
};

struct auth_provider dnsbl_provider =
{
	.name         = "dnsbl",
	.letter       = 'B',
	.init         = dnsbls_init,
	.destroy      = dnsbls_destroy,
	.start        = dnsbls_start,
	.cancel       = dnsbls_cancel,
	.timeout      = dnsbls_timeout,
	.completed    = dnsbls_initiate,
	.opt_handlers = dnsbl_options,
};
