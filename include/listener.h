/*
 *  ircd-ratbox: A slightly useful ircd.
 *  listener.h: A header for the listener code.
 *
 *  Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 *  Copyright (C) 1996-2002 Hybrid Development Team
 *  Copyright (C) 2002-2004 ircd-ratbox development team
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

#ifndef INCLUDED_listener_h
#define INCLUDED_listener_h

#include "ircd_defs.h"

struct Client;
struct cachefile;

struct Listener
{
	op_dlink_node lnode;	/* list node */
	const char *name;	/* listener name */
	op_fde_t *F;		/* file descriptor */
	int ref_count;		/* number of connection references */
	int active;		/* current state of listener */
	int ssl;		/* ssl listener */
	int defer_accept;	/* use TCP_DEFER_ACCEPT */
	bool sctp;		/* use SCTP */
	int wsock;		/* wsock listener */
	struct op_sockaddr_storage addr[2];
	char vhost[(HOSTLEN * 2) + 1];	/* virtual name of listener */

	/* Per-listener SNI certificate (optional).  When set, ssld is sent an
	 * additional 'K' command associating this cert with ssl_sni_name so
	 * that clients sending that hostname in the TLS SNI extension receive
	 * this certificate instead of the global default. */
	char *ssl_cert;      /* path to PEM certificate file */
	char *ssl_key;       /* path to PEM private key file  */
	char *ssl_sni_name;  /* hostname to match in SNI      */

	/* Per-listener MOTD (optional).  When set, send_user_motd() sends this
	 * file to clients connecting through this listener instead of the
	 * global user_motd.  Configured with motd_file = "path"; in the
	 * listen{} block. */
	struct cachefile *motd;

	/* PROXY protocol v2 support.  When non-zero, the first bytes of every
	 * new connection on this listener must be a PROXY v2 header.  The real
	 * client IP is extracted from that header before any IRC processing.
	 * Only connections from addresses in the global proxy_trusted{} list
	 * are allowed to send PROXY headers; all others are rejected. */
	int proxy;
};

extern op_dlink_list listener_list;

extern struct Listener *add_tcp_listener(int port, const char *vaddr_ip, int family, int ssl, int defer_accept, int wsock);
extern struct Listener *add_sctp_listener(int port, const char *vaddr_ip1, const char *vaddr_ip2, int ssl, int wsock);
extern void close_listener(struct Listener *listener);
extern void close_listeners(void);
extern const char *listener_server_name(const struct Listener *listener);
extern const char *get_listener_name(const struct Listener *listener);
extern void show_ports(struct Client *client);
extern void free_listener(struct Listener *);

/* Trusted proxy management (called from newconf.c) */
extern void add_trusted_proxy(const char *cidr);
extern void clear_trusted_proxies(void);

#endif /* INCLUDED_listener_h */
