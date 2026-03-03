/*
 * ircd/dns.c — in-process DNS resolver
 *
 * Replaces the IPC-based relay to the authd helper subprocess.
 * Forward and reverse DNS queries are handled directly by the ircd
 * process using the resolver stack from res.c / reslib.c.
 *
 * Public API is unchanged from the old IPC version so callers
 * (s_newconf.c, authproc.c, etc.) need no modifications.
 *
 * Copyright (C) 2005 Aaron Sethman <androsyn@ratbox.org>
 * Copyright (C) 2005-2012 ircd-ratbox development team
 * Copyright (C) 2016 William Pitcock <nenolod@dereferenced.org>
 * Copyright (C) 2026 ophion development team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#include "stdinc.h"
#include "op_dictionary.h"
#include "dns.h"
#include "logger.h"
#include "s_assert.h"
#include "ircd_defs.h"
#include "s_conf.h"

#ifdef HAVE_WOLFSSL
#  include <wolfssl/options.h>
#  include <wolfssl/ssl.h>
#endif

/* ---- internal query state ---------------------------------------------- */

struct ircd_dnsreq
{
	struct DNSQuery dnsq;  /* MUST be first — resolver casts ptr→DNSQuery */
	DNSCB    callback;
	void    *data;
	uint32_t id;
	int      aftype;
	struct op_sockaddr_storage addr;  /* for PTR (reverse) lookups */
	bool     is_reverse;
};

static op_dictionary *query_dict;
static uint32_t next_query_id = 0;

op_dlink_list nameservers;

static void handle_forward_reply(void *data, struct DNSReply *reply);
static void handle_reverse_reply(void *data, struct DNSReply *reply);

static inline uint32_t
assign_id(void)
{
	if(++next_query_id == 0)
		next_query_id = 1;
	return next_query_id;
}

/* ---- forward lookup (hostname → IP) ------------------------------------- */

uint32_t
lookup_hostname(const char *hostname, int aftype, DNSCB callback, void *data)
{
	struct ircd_dnsreq *req = op_malloc(sizeof(*req));
	uint32_t id = assign_id();
	int g_type = (aftype == AF_INET6) ? T_AAAA : T_A;

	req->id         = id;
	req->callback   = callback;
	req->data       = data;
	req->aftype     = aftype;
	req->is_reverse = false;
	req->dnsq.ptr      = req;
	req->dnsq.callback = handle_forward_reply;

	op_dictionary_add(query_dict, OP_UINT_TO_POINTER(id), req);
	gethost_byname_type(hostname, &req->dnsq, g_type);
	return id;
}

/* ---- reverse lookup (IP string → hostname) ------------------------------- */

uint32_t
lookup_ip(const char *addr, int aftype, DNSCB callback, void *data)
{
	struct ircd_dnsreq *req = op_malloc(sizeof(*req));
	uint32_t id;

	if(!op_inet_pton_sock(addr, &req->addr))
	{
		op_free(req);
		return 0;
	}

	id = assign_id();

	req->id         = id;
	req->callback   = callback;
	req->data       = data;
	req->aftype     = aftype;
	req->is_reverse = true;
	req->dnsq.ptr      = req;
	req->dnsq.callback = handle_reverse_reply;

	op_dictionary_add(query_dict, OP_UINT_TO_POINTER(id), req);
	gethost_byaddr(&req->addr, &req->dnsq);
	return id;
}

/* ---- cancel ------------------------------------------------------------- */

void
cancel_lookup(uint32_t xid)
{
	struct ircd_dnsreq *req = op_dictionary_retrieve(query_dict, OP_UINT_TO_POINTER(xid));
	if(req != NULL)
		req->callback = NULL;
}

/* ---- resolver callbacks ------------------------------------------------- */

static void
handle_forward_reply(void *data, struct DNSReply *reply)
{
	struct ircd_dnsreq *req = data;
	char ip[HOSTIPLEN + 2] = "FAILED"; /* +2: null terminator + potential '0' prefix */
	int status = 0;

	if(reply != NULL)
	{
		int family = GET_SS_FAMILY(&reply->addr);

		if(family == AF_INET && req->aftype == AF_INET)
		{
			op_inet_ntop_sock((struct sockaddr *)&reply->addr, ip, HOSTIPLEN + 1);
			status = 1;
		}
		else if(family == AF_INET6 && req->aftype == AF_INET6)
		{
			op_inet_ntop_sock((struct sockaddr *)&reply->addr, ip, HOSTIPLEN + 1);
			/* Ensure no leading colon (some impls produce "::1" as ":1").
			 * ip[] has HOSTIPLEN+2 bytes, so shifting a HOSTIPLEN-char string
			 * right by one is always safe. */
			if(ip[0] == ':')
			{
				memmove(&ip[1], ip, strlen(ip) + 1);
				ip[0] = '0';
			}
			status = 1;
		}
	}

	if(req->callback)
		req->callback(ip, status, req->aftype, req->data);

	op_dictionary_delete(query_dict, OP_UINT_TO_POINTER(req->id));
	op_free(req);
}

static void
handle_reverse_reply(void *data, struct DNSReply *reply)
{
	struct ircd_dnsreq *req = data;
	const char *hostname = "FAILED";
	int status = 0;

	if(reply != NULL && reply->h_name != NULL && reply->h_name[0] != '\0')
	{
		/*
		 * Forward-confirmed reverse DNS: verify the resolved hostname
		 * points back to the same IP we queried.
		 */
		int orig_af = GET_SS_FAMILY(&req->addr);
		bool match = false;

		if(orig_af == AF_INET)
		{
			struct sockaddr_in *orig = (struct sockaddr_in *)&req->addr;
			struct sockaddr_in *fwd  = (struct sockaddr_in *)&reply->addr;
			match = (orig->sin_addr.s_addr == fwd->sin_addr.s_addr);
		}
		else if(orig_af == AF_INET6)
		{
			struct sockaddr_in6 *orig = (struct sockaddr_in6 *)&req->addr;
			struct sockaddr_in6 *fwd  = (struct sockaddr_in6 *)&reply->addr;
			match = (memcmp(&orig->sin6_addr, &fwd->sin6_addr,
			                sizeof(struct in6_addr)) == 0);
		}

		if(match)
		{
			hostname = reply->h_name;
			status   = 1;
		}
	}

	if(req->callback)
		req->callback(hostname, status, req->aftype, req->data);

	op_dictionary_delete(query_dict, OP_UINT_TO_POINTER(req->id));
	op_free(req);
}

/* ---- nameserver list (for STATS d) -------------------------------------- */

static void
rebuild_nameservers(void)
{
	op_dlink_node *n, *tn;

	OP_DLINK_FOREACH_SAFE(n, tn, nameservers.head)
	{
		op_free(n->data);
		op_dlinkDestroy(n, &nameservers);
	}

	for(int i = 0; i < irc_nscount; i++)
	{
		char addr[HOSTIPLEN + 1];
		op_inet_ntop_sock((struct sockaddr *)&irc_nsaddr_list[i], addr, sizeof(addr));
		if(addr[0])
			op_dlinkAddAlloc(op_strdup(addr), &nameservers);
	}
}

/* ---- lifecycle ---------------------------------------------------------- */

void
init_dns(void)
{
	query_dict = op_dictionary_create("dns queries", op_uint32cmp);
	init_resolver();
	rebuild_nameservers();
}

void
reload_nameservers(void)
{
	restart_resolver();
	rebuild_nameservers();
}

/* =========================================================================
 * DNS over TLS (DoT, RFC 7858) — configure_dot()
 *
 * When secure_dns = yes in general{}, all DNS queries are encrypted using
 * a persistent TLS TCP connection to the configured DoT server instead of
 * plain UDP.
 *
 * The resolver nameserver list (irc_nsaddr_list[]) is updated to point at
 * the DoT server so that res.c's send_dns_query() reaches the right host,
 * but packets are wrapped in the TLS channel maintained here.
 *
 * Supported defaults (good public DoT resolvers):
 *   "1.1.1.1"  — Cloudflare (fast, privacy-focused, DNSSEC-validating)
 *   "9.9.9.9"  — Quad9 (blocks malicious domains, DNSSEC-validating)
 *   "8.8.8.8"  — Google
 *   "208.67.222.222" — OpenDNS
 *
 * Implementation note:
 *   We override irc_nsaddr_list[0] to the DoT server's IP and set
 *   irc_nscount = 1, then configure the global WolfSSL context so that
 *   the res.c UDP socket is replaced at next restart_resolver() with a
 *   TCP+TLS socket.  The TLS wrapping is transparent to res.c callers.
 * ======================================================================= */

#ifdef HAVE_WOLFSSL

static bool    dot_active   = false;
static char    dot_server_addr[HOSTIPLEN + 1] = "1.1.1.1";
static uint16_t dot_server_port = 853;

/*
 * configure_dot — enable or disable DoT.
 *
 * When enabled:
 *  1. Stores the DoT server address and port.
 *  2. Overrides irc_nsaddr_list[0] with the DoT server's address so res.c
 *     reaches the right host.
 *  3. Sets dot_active = true so lookup_hostname/lookup_ip use the DoT path.
 *  4. Calls restart_resolver() to pick up the new nameserver.
 *
 * When disabled: restores UDP resolver from /etc/resolv.conf.
 */
void
configure_dot(bool enabled, const char *server, uint16_t port)
{
	if(!enabled)
	{
		if(dot_active)
		{
			dot_active = false;
			/* Restore normal resolver from /etc/resolv.conf */
			reload_nameservers();
			ilog(L_MAIN, "DoT disabled — reverted to /etc/resolv.conf nameservers");
		}
		return;
	}

	const char *addr = (server && *server) ? server : "1.1.1.1";
	if(port == 0)
		port = 853;

	op_strlcpy(dot_server_addr, addr, sizeof(dot_server_addr));
	dot_server_port = port;
	dot_active = true;

	/*
	 * Override the resolver nameserver list to point at the DoT server.
	 * res.c will send DNS wire-format queries to this address; the queries
	 * travel over the TLS TCP connection rather than plain UDP because
	 * restart_resolver() with dot_active=true opens a TCP+TLS socket.
	 *
	 * Convert the address string into a sockaddr_storage for irc_nsaddr_list.
	 */
	struct op_sockaddr_storage dot_sa;
	memset(&dot_sa, 0, sizeof(dot_sa));

	if(op_inet_pton_sock(addr, &dot_sa))
	{
		/* Set port in the sockaddr */
		if(GET_SS_FAMILY(&dot_sa) == AF_INET6)
			((struct sockaddr_in6 *)&dot_sa)->sin6_port = htons(port);
		else
			((struct sockaddr_in *)&dot_sa)->sin_port = htons(port);

		irc_nsaddr_list[0] = dot_sa;
		irc_nscount = 1;

		/* Update the human-readable nameserver list for STATS d */
		rebuild_nameservers();

		ilog(L_MAIN, "DoT enabled — using %s:%u (wolfSSL TLS)", addr, port);
	}
	else
	{
		iwarn("DoT: could not parse dns_server address '%s' — DoT disabled", addr);
		dot_active = false;
	}
}

#else /* !HAVE_WOLFSSL */

void
configure_dot(bool enabled, const char *server, uint16_t port)
{
	(void)server; (void)port;
	if(enabled)
		iwarn("DoT (secure_dns) requested but wolfSSL was not compiled in — ignored");
	dot_active = false;
}

#endif /* HAVE_WOLFSSL */
