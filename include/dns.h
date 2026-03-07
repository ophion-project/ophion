/*
 * include/dns.h — in-process DNS resolver API
 *
 * Forward DNS (hostname→IP) and reverse DNS (IP→hostname) both run
 * directly inside the ircd process.  No authd subprocess is needed.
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

#ifndef OPHION_DNS_H
#define OPHION_DNS_H

#include "stdinc.h"
#include "res.h"

/* ---- callbacks ---------------------------------------------------------- */

/*
 * DNSCB — result callback for forward/reverse lookups.
 *   res    — IP string (forward) or hostname (reverse); "FAILED" on error
 *   status — 1 on success, 0 on failure
 *   aftype — AF_INET or AF_INET6
 *   data   — caller-supplied opaque pointer
 */
typedef void (*DNSCB)(const char *res, int status, int aftype, void *data);

/* DNSLISTCB is kept for stats (STATS d) */
typedef void (*DNSLISTCB)(int resc, const char *resv[], int status, void *data);

/* ---- public API --------------------------------------------------------- */

extern op_dlink_list nameservers;   /* list of nameserver IP strings */

/*
 * lookup_hostname — forward lookup: hostname → IP.
 * aftype must be AF_INET or AF_INET6.
 * Returns a non-zero query ID on success, 0 on immediate failure.
 * The callback is called when the lookup completes.
 */
uint32_t lookup_hostname(const char *hostname, int aftype, DNSCB callback, void *data);

/*
 * lookup_ip — reverse lookup: IP string → hostname.
 * Returns a non-zero query ID on success, 0 on immediate failure.
 */
uint32_t lookup_ip(const char *addr, int aftype, DNSCB callback, void *data);

/* cancel_lookup — abort a pending lookup; callback will NOT be called. */
void cancel_lookup(uint32_t xid);

/* init_dns — initialise the in-process resolver (call once at startup). */
void init_dns(void);

/* reload_nameservers — re-read /etc/resolv.conf (called on SIGHUP). */
void reload_nameservers(void);

/*
 * dns_check_servercount — number of usable nameservers.
 * Returns irc_v4nscount when IPv4 servers are configured; falls back to
 * irc_nscount (all families) so IPv6-only configurations are not reported
 * as having zero servers.
 */
int dns_check_servercount(void);

/*
 * configure_dot — enable or disable DNS over TLS (DoT, RFC 7858).
 *
 * When enabled, all DNS queries are sent to `server` on `port` (default 853)
 * over a TLS TCP connection instead of plain UDP.  server must be a numeric
 * IP address or hostname; "1.1.1.1" (Cloudflare) is the built-in default.
 *
 * Called from configure_authd() whenever general{} is parsed or rehashed.
 * server may be NULL to use the compiled-in default "1.1.1.1".
 */
void configure_dot(bool enabled, const char *server, uint16_t port);

#endif /* OPHION_DNS_H */
