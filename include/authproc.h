/*
 * Ophion IRC Daemon
 * include/authproc.h: In-process client authentication (rDNS + DNSBL).
 *
 * Copyright (C) 2005-2016 ircd-ratbox / charybdis development teams
 * Copyright (C) 2026 ophion development team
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301
 * USA
 */

#ifndef OPHION_AUTHPROC_H
#define OPHION_AUTHPROC_H

#include "stdinc.h"
#include "op_dictionary.h"
#include "client.h"

struct DNSBLEntryStats
{
	char *host;
	uint8_t iptype;
	unsigned int hits;
};

extern op_dictionary *dnsbl_stats;

/* Lifecycle */
void init_authd(void);
void configure_authd(void);
void rehash_authd(void);

/* Per-client auth flow */
void authd_initiate_client(struct Client *, bool defer);
void authd_deferred_client(struct Client *);
void authd_accept_client(struct Client *client_p, const char *host);
void authd_reject_client(struct Client *client_p, const char *host,
                         char cause, const char *data, const char *reason);
void authd_abort_client(struct Client *);

/* DNSBL hit actions */
#define DNSBL_ACTION_REJECT  0  /* disconnect with ERR_YOUREBANNEDCREEP (default) */
#define DNSBL_ACTION_WARN    1  /* log to opers but allow the client through       */
#define DNSBL_ACTION_KLINE   2  /* add a temporary K-line then disconnect          */

void add_dnsbl_entry(const char *host, const char *reason, uint8_t iptype,
                     op_dlink_list *filters, uint8_t action, time_t duration,
                     bool log_hits, bool enabled);
void del_dnsbl_entry(const char *host);
void del_dnsbl_entry_all(void);

/* IP blocklist (iplist{}) — downloaded CIDR/IP lists */
void add_iplist_entry(const char *url, const char *name, const char *reason,
                      uint8_t action, time_t duration, time_t refresh,
                      bool log_hits, bool enabled);
void del_iplist_entry_all(void);
void iplist_fetch_all(void);

/* Timeout tuning — called from newconf.c during config load */
bool set_authd_timeout(const char *key, int timeout);

void rdns_check_enable(bool enabled);
void flush_rdns_cache(void);

/* OPM stub API — OPM checking was removed; these are no-ops kept for
 * config-file compatibility so existing ircd.conf opm{} blocks do not
 * cause compile or parse errors. */
void conf_create_opm_listener(const char *ip, uint16_t port);
void create_opm_listener(const char *ip, uint16_t port);
void conf_create_opm_proxy_scanner(const char *type, uint16_t port);
void create_opm_proxy_scanner(const char *type, uint16_t port);
void delete_opm_proxy_scanner(const char *type, uint16_t port);
void delete_opm_proxy_scanner_all(void);
void delete_opm_listener_all(void);
void opm_check_enable(bool enabled);

#endif /* OPHION_AUTHPROC_H */
