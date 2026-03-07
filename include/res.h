/*
 * include/res.h — async DNS resolver public interface
 *
 * Copyright (C) 2024-2026 Ophion IRC development team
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
 * This is the only resolver header external callers need.  All legacy
 * reslib.h wire-format internals are now private to res.c.
 */

#ifndef OPHION_RES_H
#define OPHION_RES_H

#include "ircd_defs.h"   /* IRCD_RES_HOSTLEN, op_sockaddr_storage */

/* Maximum number of nameservers read from /etc/resolv.conf */
#define IRCD_MAXNS 10

/* DNS record types — used by gethost_byname_type callers */
#define T_A     1
#define T_AAAA  28
#define T_PTR   12

/* ---- resolver callback types ------------------------------------------- */

struct DNSReply {
	char                         *h_name;  /* hostname (PTR result, or NULL) */
	struct op_sockaddr_storage    addr;    /* resolved address */
};

struct DNSQuery {
	void  *ptr;
	void (*callback)(void *ptr, struct DNSReply *reply);
};

/* ---- nameserver list (exported for STATS d) ----------------------------- */

extern struct op_sockaddr_storage irc_nsaddr_list[IRCD_MAXNS];
extern int irc_nscount;    /* total nameservers — all address families */
extern int irc_v4nscount;  /* IPv4-only nameserver count */

/* ---- public resolver API ------------------------------------------------ */

void init_resolver(void);
void restart_resolver(void);

/* DNS over TLS (RFC 7858).  sa must have the address family set; port is
 * applied separately so the caller need not worry about sockaddr variants.
 * When wolfSSL is not compiled in, res_enable_dot() logs a warning and is
 * otherwise a no-op. */
void res_enable_dot(const struct op_sockaddr_storage *sa,
                    const char *addr_str, uint16_t port);
void res_disable_dot(void);

/* Forward lookup (hostname → address).  type must be T_A or T_AAAA. */
void gethost_byname_type(const char *name, struct DNSQuery *query, int type);

/* Reverse lookup (address → hostname).  Performs fcrdns verification. */
void gethost_byaddr(const struct op_sockaddr_storage *addr,
                    struct DNSQuery *query);

/* Build a reverse-DNS query name (PTR / DNSBL suffix). */
void build_rdns(char *buf, size_t size,
                const struct op_sockaddr_storage *addr, const char *suffix);

#endif /* OPHION_RES_H */
