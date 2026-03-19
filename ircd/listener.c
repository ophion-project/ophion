/*
 *  ophion: A modern IRC server.
 *  listener.c: Listens on a port.
 *
 *  Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 *  Copyright (C) 1996-2002 Hybrid Development Team
 *  Copyright (C) 2002-2005 ircd-ratbox development team
 *  Copyright (C) 2021 Ariadne Conill
 *  Copyright (C) 2024-2026 ophion contributors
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
#include "setup.h"
#include "listener.h"
#include "client.h"
#include "match.h"
#include "ircd.h"
#include "ircd_defs.h"
#include "numeric.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "s_stats.h"
#include "send.h"
#include "authproc.h"
#include "reject.h"
#include "hostmask.h"
#include "sslproc.h"
#include "wsproc.h"
#include "hash.h"
#include "s_assert.h"
#include "logger.h"
#include "cache.h"

/* ---------- state ------------------------------------------------------- */

op_dlink_list listener_list = {};

/* ---------- PROXY protocol v2 ------------------------------------------ */

/*
 * Wire format of a PROXY v2 header (RFC-like, from the HAProxy specification):
 *
 *   Bytes  0-11   Fixed 12-byte signature (PROXY_V2_SIG)
 *   Byte  12      version (high nibble, must be 0x2) | command (low nibble)
 *                   0x0 = LOCAL  (health check; ignore addresses)
 *                   0x1 = PROXY  (real connection; parse addresses)
 *   Byte  13      address family (high nibble) | transport protocol (low nibble)
 *                   0x11 = AF_INET  / STREAM  (TCP/IPv4)
 *                   0x21 = AF_INET6 / STREAM  (TCP/IPv6)
 *                   0x31 = AF_UNIX  / STREAM  (not useful for IRC; keep LB IP)
 *                   0x00 = UNSPEC             (keep LB IP)
 *   Bytes 14-15   uint16_t (big-endian): length of the address section
 *   Bytes 16+     address section (variable, depends on family/protocol)
 *
 * Address sections we care about:
 *   TCP/IPv4 (family 0x11, len >= 12):  src_addr(4) dst_addr(4) src_port(2) dst_port(2)
 *   TCP/IPv6 (family 0x21, len >= 36):  src_addr(16) dst_addr(16) src_port(2) dst_port(2)
 */

#define PROXY_V2_SIG      "\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A"
#define PROXY_V2_SIG_LEN  12
#define PROXY_V2_HDR_LEN  16   /* fixed header: sig + ver_cmd + fam + len */
#define PROXY_V2_MAX_LEN  232  /* HDR + largest possible addr block (216 for Unix) */

#ifdef _MSC_VER
# pragma pack(push, 1)
#endif

struct proxy_v2_hdr {
	uint8_t  sig[12];
	uint8_t  ver_cmd;
	uint8_t  fam;
	uint16_t len;        /* big-endian, byte count of address section */
} __attribute__((packed));

struct proxy_v2_addr_v4 {
	uint32_t src_addr, dst_addr;
	uint16_t src_port, dst_port;
} __attribute__((packed));

struct proxy_v2_addr_v6 {
	uint8_t  src_addr[16], dst_addr[16];
	uint16_t src_port, dst_port;
} __attribute__((packed));

#ifdef _MSC_VER
# pragma pack(pop)
#endif

/* ---------- trusted proxy list ------------------------------------------ */

struct TrustedProxy {
	op_dlink_node              node;
	struct op_sockaddr_storage net;   /* network address (already masked) */
	int                        bits;  /* CIDR prefix length               */
};

static op_dlink_list trusted_proxy_list = {};

void
clear_trusted_proxies(void)
{
	op_dlink_node *n, *tn;
	OP_DLINK_FOREACH_SAFE(n, tn, trusted_proxy_list.head)
	{
		struct TrustedProxy *tp = n->data;
		op_dlinkDelete(n, &trusted_proxy_list);
		op_free(tp);
	}
}

void
add_trusted_proxy(const char *cidr)
{
	struct op_sockaddr_storage net;
	int bits;
	int type = parse_netmask_strict(cidr, &net, &bits);

	if(type != HM_IPV4 && type != HM_IPV6)
	{
		ilog(L_MAIN, "proxy_trusted: ignoring invalid CIDR '%s'", cidr);
		return;
	}

	struct TrustedProxy *tp = op_malloc(sizeof(*tp));
	tp->net  = net;
	tp->bits = bits;
	op_dlinkAdd(tp, &tp->node, &trusted_proxy_list);
}

/* Returns true if addr is covered by any trusted proxy CIDR. */
static bool
find_trusted_proxy(const struct sockaddr *addr)
{
	op_dlink_node *n;

	OP_DLINK_FOREACH(n, trusted_proxy_list.head)
	{
		struct TrustedProxy *tp = n->data;
		int family = GET_SS_FAMILY(&tp->net);

		if(addr->sa_family != family)
			continue;

		if(family == AF_INET)
		{
			const struct sockaddr_in *a = (const struct sockaddr_in *)addr;
			const struct sockaddr_in *net4 = (const struct sockaddr_in *)&tp->net;
			int bits = tp->bits;

			if(bits == 0)
				return true;

			uint32_t mask = bits >= 32 ? 0xFFFFFFFFu
			                           : htonl(~((1u << (32 - bits)) - 1u));
			if((a->sin_addr.s_addr & mask) == (net4->sin_addr.s_addr & mask))
				return true;
		}
		else if(family == AF_INET6)
		{
			const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)addr;
			const struct sockaddr_in6 *net6 = (const struct sockaddr_in6 *)&tp->net;
			int bits = tp->bits;
			int full = bits / 8;
			int rem  = bits % 8;

			if(bits == 0)
				return true;

			if(memcmp(a->sin6_addr.s6_addr,
			          net6->sin6_addr.s6_addr, full) != 0)
				continue;

			if(rem == 0)
				return true;

			uint8_t mask8 = (uint8_t)(0xFF << (8 - rem));
			if((a->sin6_addr.s6_addr[full] & mask8) ==
			   (net6->sin6_addr.s6_addr[full] & mask8))
				return true;
		}
	}

	return false;
}

/* ---------- forward declarations ---------------------------------------- */

static int  accept_precallback(op_fde_t *F, struct sockaddr *addr, op_socklen_t addrlen, void *data);
static void accept_callback(op_fde_t *F, int status, struct sockaddr *addr, op_socklen_t addrlen, void *data);
static void complete_connection(struct Client *new_client, op_fde_t *F, struct Listener *listener);
static void proxy_v2_read_cb(op_fde_t *F, void *data);
static SSL_OPEN_CB accept_sslcallback;

/* Append the string form of sa (AF_INET or AF_INET6) at buf + strlen(buf). */
static void
vhost_fmt_addr(char *buf, size_t bufsz, const struct op_sockaddr_storage *sa)
{
	size_t used = strlen(buf);
	if(used >= bufsz)
		return;
	if(GET_SS_FAMILY(sa) == AF_INET6)
	{
		const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)sa;
		op_inet_ntop(AF_INET6, &in6->sin6_addr, buf + used, bufsz - used);
	}
	else if(GET_SS_FAMILY(sa) == AF_INET)
	{
		const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
		op_inet_ntop(AF_INET, &in->sin_addr, buf + used, bufsz - used);
	}
}

/* ---------- listener management ----------------------------------------- */

static struct Listener *
make_listener(struct op_sockaddr_storage *addr)
{
	struct Listener *listener = op_malloc(sizeof(struct Listener));
	listener->name = me.name;
	listener->F = NULL;

	memcpy(&listener->addr, addr, sizeof(listener->addr));
	return listener;
}

void
free_listener(struct Listener *listener)
{
	s_assert(NULL != listener);
	if(listener == NULL)
		return;

	op_free(listener->ssl_cert);
	op_free(listener->ssl_key);
	op_free(listener->ssl_sni_name);
	free_cachefile(listener->motd);
	op_dlinkDelete(&listener->lnode, &listener_list);
	op_free(listener);
}

/*
 * get_listener_port - return displayable listener port
 */
static uint16_t
get_listener_port(const struct Listener *listener)
{
	return ntohs(GET_SS_PORT(&listener->addr[0]));
}

/*
 * listener_server_name - effective server name for this listener
 *
 * When a listener has an ssl_sni_name configured, that hostname is the one
 * the server presented in the TLS certificate.  Return it so that IRC-level
 * messages (RPL_YOURHOST, RPL_MYINFO, MOTD header) are consistent with the
 * TLS identity the client actually connected to.  Falls back to me.name.
 */
const char *
listener_server_name(const struct Listener *listener)
{
	if(listener && listener->ssl_sni_name)
		return listener->ssl_sni_name;
	return me.name;
}

/*
 * get_listener_name - return displayable listener name and port
 *
 * Precondition: listener must not be NULL (callers ensure this by only
 * calling after a successful accept or from contexts where a live listener
 * is guaranteed).  A NULL guard is included defensively; it returns just
 * the server name without port information in the impossible case.
 */
const char *
get_listener_name(const struct Listener *listener)
{
	static char buf[BUFSIZE];

	if(listener == NULL)
	{
		snprintf(buf, sizeof(buf), "%s", me.name);
		return buf;
	}
	snprintf(buf, sizeof(buf), "%s[%s/%u]",
		listener_server_name(listener), listener->name, get_listener_port(listener));
	return buf;
}

/*
 * show_ports - send port listing to a client
 */
void
show_ports(struct Client *source_p)
{
	op_dlink_node *n;

	OP_DLINK_FOREACH(n, listener_list.head)
	{
		struct Listener *listener = n->data;
		char flags[48] = "";

		op_strlcat(flags, listener->sctp ? " sctp" : " tcp", sizeof(flags));
		if(listener->ssl)   op_strlcat(flags, " ssl",   sizeof(flags));
		if(listener->wsock) op_strlcat(flags, " wsock", sizeof(flags));
		if(listener->proxy) op_strlcat(flags, " proxy", sizeof(flags));

		sendto_one_numeric(source_p, RPL_STATSPLINE,
			form_str(RPL_STATSPLINE), 'P',
			get_listener_port(listener),
			IsOperAdmin(source_p) ? listener->name : me.name,
			listener->ref_count,
			(listener->active) ? "active" : "disabled",
			flags);
	}
}

/* ---------- socket setup ------------------------------------------------ */

/*
 * inetport - create a listener socket in the AF_INET or AF_INET6 domain,
 * bind it to the port given in 'port' and listen to it.
 * Returns 1 on success, 0 on failure.
 */
static int
inetport(struct Listener *listener)
{
	op_fde_t *F;

	if(listener->sctp)
	{
#ifdef HAVE_LIBSCTP
		/* Only AF_INET6 sockets can have both AF_INET and AF_INET6 addresses */
		F = op_socket(AF_INET6, SOCK_STREAM, IPPROTO_SCTP, "Listener socket");
#else
		F = NULL;
#endif
	}
	else
	{
		F = op_socket(GET_SS_FAMILY(&listener->addr[0]), SOCK_STREAM, IPPROTO_TCP, "Listener socket");
	}

	/* Build the vhost display string */
	memset(listener->vhost, 0, sizeof(listener->vhost));
	vhost_fmt_addr(listener->vhost, sizeof(listener->vhost), &listener->addr[0]);

	if(GET_SS_FAMILY(&listener->addr[1]) == AF_INET6 ||
	   GET_SS_FAMILY(&listener->addr[1]) == AF_INET)
	{
		op_strlcat(listener->vhost, "&", sizeof(listener->vhost));
		vhost_fmt_addr(listener->vhost, sizeof(listener->vhost), &listener->addr[1]);
	}

	if(listener->vhost[0] != '\0')
		listener->name = listener->vhost;

	if(F == NULL)
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"Cannot open socket for listener on %s port %d",
			listener->sctp ? "SCTP" : "TCP",
			get_listener_port(listener));
		ilog(L_MAIN, "Cannot open socket for %s listener %s",
			listener->sctp ? "SCTP" : "TCP",
			get_listener_name(listener));
		return 0;
	}

	int ret;

	if(listener->sctp)
		ret = op_sctp_bindx(F, listener->addr, ARRAY_SIZE(listener->addr));
	else
		ret = op_bind(F, (struct sockaddr *)&listener->addr[0]);

	if(ret)
	{
		const char *errstr = strerror(op_get_sockerr(F));
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"Cannot bind for listener on %s port %d: %s",
			listener->sctp ? "SCTP" : "TCP",
			get_listener_port(listener), errstr);
		ilog(L_MAIN, "Cannot bind for %s listener %s: %s",
			listener->sctp ? "SCTP" : "TCP",
			get_listener_name(listener), errstr);
		op_close(F);
		return 0;
	}

	if(op_listen(F, SOMAXCONN, listener->defer_accept))
	{
		const char *errstr = strerror(op_get_sockerr(F));
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"Cannot listen() for listener on %s port %d: %s",
			listener->sctp ? "SCTP" : "TCP",
			get_listener_port(listener), errstr);
		ilog(L_MAIN, "Cannot listen() for %s listener %s: %s",
			listener->sctp ? "SCTP" : "TCP",
			get_listener_name(listener), errstr);
		op_close(F);
		return 0;
	}

	listener->F = F;

	op_accept_tcp(listener->F, accept_precallback, accept_callback, listener);
	return 1;
}

/* Returns true if addr[0..N-1] matches listener->addr[0..N-1] exactly. */
static bool
listener_addrs_match(const struct Listener *listener,
                     const struct op_sockaddr_storage *addr)
{
	for(int i = 0; i < (int)ARRAY_SIZE(listener->addr); i++)
	{
		if(GET_SS_FAMILY(&addr[i]) != GET_SS_FAMILY(&listener->addr[i]))
			return false;

		switch(GET_SS_FAMILY(&addr[i]))
		{
		case AF_INET:
			{
				const struct sockaddr_in *in4  = (const struct sockaddr_in *)&addr[i];
				const struct sockaddr_in *lin4 = (const struct sockaddr_in *)&listener->addr[i];

				if(in4->sin_addr.s_addr != lin4->sin_addr.s_addr ||
				   in4->sin_port != lin4->sin_port)
					return false;
				break;
			}

		case AF_INET6:
			{
				const struct sockaddr_in6 *in6  = (const struct sockaddr_in6 *)&addr[i];
				const struct sockaddr_in6 *lin6 = (const struct sockaddr_in6 *)&listener->addr[i];

				if(!IN6_ARE_ADDR_EQUAL(&in6->sin6_addr, &lin6->sin6_addr) ||
				   in6->sin6_port != lin6->sin6_port)
					return false;
				break;
			}

		default:
			break;
		}
	}
	return true;
}

static struct Listener *
find_listener(struct op_sockaddr_storage *addr, int sctp)
{
	op_dlink_node *n;
	struct Listener *last_closed = NULL;

	OP_DLINK_FOREACH(n, listener_list.head)
	{
		struct Listener *listener = n->data;

		if(listener->sctp != sctp)
			continue;

		if(!listener_addrs_match(listener, addr))
			continue;

		if(listener->F == NULL)
			last_closed = listener;
		else
			return listener;
	}

	return last_closed;
}

/* ---------- listener creation ------------------------------------------- */

/*
 * add_tcp_listener - create a new TCP listener
 * port      - the port number to listen on
 * vhost_ip  - if non-null, must be a valid IP address string
 */
struct Listener *
add_tcp_listener(int port, const char *vhost_ip, int family, int ssl, int defer_accept, int wsock)
{
	struct Listener *listener;
	struct op_sockaddr_storage vaddr[ARRAY_SIZE(listener->addr)];

	if(port == 0)
		return NULL;

	memset(&vaddr, 0, sizeof(vaddr));
	SET_SS_FAMILY(&vaddr[0], AF_UNSPEC);
	SET_SS_LEN(&vaddr[0], sizeof(struct sockaddr_storage));
	SET_SS_FAMILY(&vaddr[1], AF_UNSPEC);
	SET_SS_LEN(&vaddr[1], sizeof(struct sockaddr_storage));

	if(vhost_ip != NULL)
	{
		if(family == AF_INET)
		{
			if(op_inet_pton(family, vhost_ip,
				&((struct sockaddr_in *)&vaddr[0])->sin_addr) <= 0)
				return NULL;
		}
		else
		{
			if(op_inet_pton(family, vhost_ip,
				&((struct sockaddr_in6 *)&vaddr[0])->sin6_addr) <= 0)
				return NULL;
		}
	}
	else
	{
		switch(family)
		{
		case AF_INET:
			((struct sockaddr_in *)&vaddr[0])->sin_addr.s_addr = INADDR_ANY;
			break;
		case AF_INET6:
			memcpy(&((struct sockaddr_in6 *)&vaddr[0])->sin6_addr,
				&in6addr_any, sizeof(struct in6_addr));
			break;
		default:
			return NULL;
		}
	}

	switch(family)
	{
	case AF_INET:
		SET_SS_LEN(&vaddr[0], sizeof(struct sockaddr_in));
		SET_SS_FAMILY(&vaddr[0], AF_INET);
		SET_SS_PORT(&vaddr[0], htons(port));
		break;
	case AF_INET6:
		SET_SS_LEN(&vaddr[0], sizeof(struct sockaddr_in6));
		SET_SS_FAMILY(&vaddr[0], AF_INET6);
		SET_SS_PORT(&vaddr[0], htons(port));
		break;
	default:
		break;
	}

	if((listener = find_listener(vaddr, 0)))
	{
		if(listener->F != NULL)
			return listener;
	}
	else
	{
		listener = make_listener(vaddr);
		op_dlinkAdd(listener, &listener->lnode, &listener_list);
	}

	listener->F = NULL;
	listener->ssl = ssl;
	listener->defer_accept = defer_accept;
	listener->sctp = 0;
	listener->wsock = wsock;

	if(inetport(listener))
		listener->active = 1;
	else
		close_listener(listener);

	return listener;
}

/*
 * add_sctp_listener - create a new SCTP listener
 * port         - the port number to listen on
 * vhost_ip1/2  - if non-null, must be valid IP address strings
 */
struct Listener *
add_sctp_listener(int port, const char *vhost_ip1, const char *vhost_ip2, int ssl, int wsock)
{
	struct Listener *listener;
	struct op_sockaddr_storage vaddr[ARRAY_SIZE(listener->addr)];

	if(port == 0)
		return NULL;

	memset(&vaddr, 0, sizeof(vaddr));

	if(vhost_ip1 != NULL)
	{
		if(op_inet_pton_sock(vhost_ip1, &vaddr[0]) <= 0)
			return NULL;

		if(vhost_ip2 != NULL)
		{
			if(op_inet_pton_sock(vhost_ip2, &vaddr[1]) <= 0)
				return NULL;
		}
		else
		{
			SET_SS_FAMILY(&vaddr[1], AF_UNSPEC);
			SET_SS_LEN(&vaddr[1], sizeof(struct sockaddr_storage));
		}

		if(GET_SS_FAMILY(&vaddr[0]) == AF_INET && GET_SS_FAMILY(&vaddr[1]) == AF_INET6)
		{
			/* Always put INET6 first */
			struct op_sockaddr_storage tmp = vaddr[0];
			vaddr[0] = vaddr[1];
			vaddr[1] = tmp;
		}
	}
	else
	{
		memcpy(&((struct sockaddr_in6 *)&vaddr[0])->sin6_addr,
			&in6addr_any, sizeof(struct in6_addr));
		SET_SS_FAMILY(&vaddr[0], AF_INET6);
		SET_SS_LEN(&vaddr[0], sizeof(struct sockaddr_in6));

		SET_SS_FAMILY(&vaddr[1], AF_UNSPEC);
		SET_SS_LEN(&vaddr[1], sizeof(struct sockaddr_storage));
	}

	SET_SS_PORT(&vaddr[0], htons(port));
	SET_SS_PORT(&vaddr[1], htons(port));

	if((listener = find_listener(vaddr, 1)))
	{
		if(listener->F != NULL)
			return listener;
	}
	else
	{
		listener = make_listener(vaddr);
		op_dlinkAdd(listener, &listener->lnode, &listener_list);
	}

	listener->F = NULL;
	listener->ssl = ssl;
	listener->defer_accept = 0;
	listener->sctp = 1;
	listener->wsock = wsock;

	if(inetport(listener))
		listener->active = 1;
	else
		close_listener(listener);

	return listener;
}

/*
 * close_listener - close a single listener
 */
void
close_listener(struct Listener *listener)
{
	s_assert(listener != NULL);
	if(listener == NULL)
		return;

	if(listener->F != NULL)
	{
		op_close(listener->F);
		listener->F = NULL;
	}

	listener->active = 0;

	if(listener->ref_count)
		return;

	free_listener(listener);
}

/*
 * close_listeners - close and free all listeners that are not being used
 */
void
close_listeners(void)
{
	op_dlink_node *n, *tn;

	OP_DLINK_FOREACH_SAFE(n, tn, listener_list.head)
	{
		struct Listener *listener = n->data;

		close_listener(listener);
	}

	op_close_pending_fds();
}

/* ---------- connection handling ----------------------------------------- */

static const char *toofast = "ERROR :Reconnecting too fast, throttled.\r\n";

/*
 * complete_connection - finish setting up a new client after the PROXY header
 * (if any) has been consumed and the real client IP is already stored in
 * new_client->localClient->ip.  Sets up SSL/WebSocket proxy processes and
 * hands the client off to authd.
 *
 * F must be the raw TCP/Unix-socket fd at the point this is called.  For SSL
 * connections it is handed to ssld; localClient->F is updated to the local
 * end of the ssld socket pair.  Same pattern for wsock.
 */
static void
complete_connection(struct Client *new_client, op_fde_t *F, struct Listener *listener)
{
	bool defer = false;

	if(listener->ssl)
	{
		op_fde_t *xF[2];

		if(op_socketpair(AF_UNIX, SOCK_STREAM, 0, &xF[0], &xF[1],
			"Incoming ssld Connection") == -1)
		{
			SetIOError(new_client);
			exit_client(new_client, new_client, new_client, "Fatal Error");
			return;
		}

		new_client->localClient->ssl_callback = accept_sslcallback;
		defer = true;
		new_client->localClient->ssl_ctl = start_ssld_accept(F, xF[1],
			connid_get(new_client)); /* this will close F for us */

		if(new_client->localClient->ssl_ctl == NULL)
		{
			SetIOError(new_client);
			exit_client(new_client, new_client, new_client, "Service Unavailable");
			return;
		}

		F = xF[0];
		new_client->localClient->F = F;
		SetSSL(new_client);
	}

	if(listener->wsock)
	{
		op_fde_t *xF[2];

		if(op_socketpair(AF_UNIX, SOCK_STREAM, 0, &xF[0], &xF[1],
			"Incoming wsockd Connection") == -1)
		{
			SetIOError(new_client);
			exit_client(new_client, new_client, new_client, "Fatal Error");
			return;
		}

		new_client->localClient->ws_ctl = start_wsockd_accept(F, xF[1],
			connid_get(new_client)); /* this will close F for us */

		if(new_client->localClient->ws_ctl == NULL)
		{
			SetIOError(new_client);
			exit_client(new_client, new_client, new_client, "Service Unavailable");
			return;
		}

		F = xF[0];
		new_client->localClient->F = F;
	}

	authd_initiate_client(new_client, defer);
}

/*
 * proxy_v2_read_cb - consume the PROXY v2 header on a proxy = yes listener.
 *
 * Called as a read-ready callback before any IRC parsing.  Uses MSG_PEEK so
 * it can be re-armed and called again if only a partial header has arrived
 * (common on slow or rate-limited connections).  Once the full header is
 * present it is consumed with a second recv(), the client's stored IP is
 * replaced with the real source from the header, D-line / throttle checks
 * are re-run against that real IP, and the connection is handed off to
 * complete_connection().
 *
 * PROXY LOCAL (cmd 0x00) and any unrecognised commands are treated as
 * pass-throughs: the LB source IP is kept and all per-client checks are
 * skipped (LB health-check path).
 *
 * If the header fails signature or version validation it is dropped immediately.
 */
static void
proxy_v2_read_cb(op_fde_t *F, void *data)
{
	struct Client *client_p = data;
	unsigned char buf[PROXY_V2_MAX_LEN];
	ssize_t n;

	n = recv(op_get_fd(F), buf, sizeof(buf), MSG_PEEK);

	if(n < 0)
	{
		if(op_ignore_errno(errno))
		{
			op_setselect(F, OP_SELECT_READ, proxy_v2_read_cb, client_p);
			return;
		}
		exit_client(client_p, client_p, &me, "PROXY header read error");
		return;
	}

	if(n == 0)
	{
		/* Remote side closed before sending the PROXY header. */
		exit_client(client_p, client_p, &me, "Connection closed");
		return;
	}

	/* Need at least the fixed 16-byte header before we can proceed. */
	if(n < PROXY_V2_HDR_LEN)
	{
		op_setselect(F, OP_SELECT_READ, proxy_v2_read_cb, client_p);
		return;
	}

	const struct proxy_v2_hdr *hdr = (const struct proxy_v2_hdr *)buf;

	if(memcmp(hdr->sig, PROXY_V2_SIG, PROXY_V2_SIG_LEN) != 0)
	{
		ilog(L_MAIN, "PROXY v2: invalid signature from %s — dropping",
		     client_p->sockhost);
		exit_client(client_p, client_p, &me, "Invalid PROXY protocol v2 header");
		return;
	}

	if((hdr->ver_cmd & 0xF0) != 0x20)
	{
		ilog(L_MAIN, "PROXY v2: unsupported version 0x%02x from %s — dropping",
		     (hdr->ver_cmd & 0xF0) >> 4, client_p->sockhost);
		exit_client(client_p, client_p, &me, "Unsupported PROXY protocol version");
		return;
	}

	uint16_t addrlen = ntohs(hdr->len);
	size_t   total   = (size_t)PROXY_V2_HDR_LEN + addrlen;

	if(total > PROXY_V2_MAX_LEN)
	{
		ilog(L_MAIN, "PROXY v2: oversized header (%zu bytes) from %s — dropping",
		     total, client_p->sockhost);
		exit_client(client_p, client_p, &me, "PROXY protocol header too long");
		return;
	}

	/* Wait until the full header (including address section) has arrived. */
	if((size_t)n < total)
	{
		op_setselect(F, OP_SELECT_READ, proxy_v2_read_cb, client_p);
		return;
	}

	/* Consume exactly `total` bytes from the socket.  The MSG_PEEK above
	 * confirmed the bytes are present, but a short or failed read here
	 * would leave the connection desynchronised.  Treat any result other
	 * than `total` bytes consumed as a fatal protocol error. */
	{
		ssize_t consumed = recv(op_get_fd(F), buf, total, 0);
		if(consumed != (ssize_t)total)
		{
			ilog(L_MAIN, "PROXY v2: consume read returned %zd (expected %zu) from %s — dropping",
			     consumed, total, client_p->sockhost);
			exit_client(client_p, client_p, &me, "PROXY protocol consume error");
			return;
		}
	}

	uint8_t cmd = hdr->ver_cmd & 0x0F;
	uint8_t fam = hdr->fam;

	if(cmd == 0x01) /* PROXY command — replace stored IP with real client IP */
	{
		const void *addr_data = buf + PROXY_V2_HDR_LEN;

		if(fam == 0x11 &&
		   addrlen >= (uint16_t)sizeof(struct proxy_v2_addr_v4))
		{
			/* TCP over IPv4 */
			const struct proxy_v2_addr_v4 *a = addr_data;
			struct sockaddr_in sa;
			memset(&sa, 0, sizeof(sa));
			sa.sin_family      = AF_INET;
			sa.sin_addr.s_addr = a->src_addr; /* already in network byte order */
			sa.sin_port        = a->src_port;
			SET_SS_FAMILY(&client_p->localClient->ip, AF_INET);
			SET_SS_LEN(&client_p->localClient->ip, sizeof(sa));
			memcpy(&client_p->localClient->ip, &sa, sizeof(sa));
		}
		else if(fam == 0x21 &&
		        addrlen >= (uint16_t)sizeof(struct proxy_v2_addr_v6))
		{
			/* TCP over IPv6 */
			const struct proxy_v2_addr_v6 *a = addr_data;
			struct sockaddr_in6 sa6;
			memset(&sa6, 0, sizeof(sa6));
			sa6.sin6_family = AF_INET6;
			memcpy(&sa6.sin6_addr, a->src_addr, 16);
			sa6.sin6_port = a->src_port;
			SET_SS_FAMILY(&client_p->localClient->ip, AF_INET6);
			SET_SS_LEN(&client_p->localClient->ip, sizeof(sa6));
			memcpy(&client_p->localClient->ip, &sa6, sizeof(sa6));
		}
		/*
		 * For UNSPEC (0x00) or Unix-domain (0x31) families there is no
		 * routable client address to extract.  Keep the LB IP stored at
		 * accept() time; D-line / throttle checks against it were already
		 * bypassed by accept_precallback for trusted proxies.
		 */

		/* Update string representations with the real IP. */
		op_inet_ntop_sock((struct sockaddr *)&client_p->localClient->ip,
			client_p->sockhost, sizeof(client_p->sockhost));
		op_strlcpy(client_p->host, client_p->sockhost, sizeof(client_p->host));

		/*
		 * Re-run the connection filters that were skipped at accept() time
		 * (because the LB IP is trusted, not the real client IP).
		 */
		struct sockaddr *real_addr =
			(struct sockaddr *)&client_p->localClient->ip;
		int real_family = GET_SS_FAMILY(&client_p->localClient->ip);

		struct ConfItem *aconf = find_dline(real_addr, real_family);

		if(aconf != NULL && (aconf->status & CONF_EXEMPTDLINE))
			goto accepted;

		if(aconf != NULL)
		{
			++ServerStats.is_ref;
			char errbuf[BUFSIZE];

			if(ConfigFileEntry.dline_with_reason)
			{
				int len = snprintf(errbuf, sizeof(errbuf),
					"ERROR :*** Banned: %s\r\n",
					get_user_ban_reason(aconf));
				if(len >= (int)(sizeof(errbuf) - 1))
				{
					errbuf[sizeof(errbuf) - 3] = '\r';
					errbuf[sizeof(errbuf) - 2] = '\n';
					errbuf[sizeof(errbuf) - 1] = '\0';
				}
			}
			else
				op_strlcpy(errbuf, "ERROR :You have been D-lined.\r\n", sizeof(errbuf));

			(void)op_write(F, errbuf, strlen(errbuf));
			exit_client(client_p, client_p, &me, "D-lined");
			return;
		}

		if(check_reject(F, real_addr))
		{
			exit_client(client_p, client_p, &me, "Rejected");
			return;
		}

		if(throttle_add(real_addr))
		{
			(void)op_write(F, toofast, strlen(toofast));
			exit_client(client_p, client_p, &me, "Throttled");
			return;
		}
	}
	/*
	 * Any cmd other than 0x01 (PROXY) — including 0x00 (LOCAL, used for
	 * LB health checks) and any future command codes — is treated as a
	 * pass-through: the client address is left as the LB IP, all bans
	 * and throttle checks are skipped, and the connection is accepted.
	 */

accepted:
	complete_connection(client_p, F, client_p->localClient->listener);
}

/*
 * add_connection - creates a client structure for a freshly accepted socket.
 *
 * For plain listeners this immediately sets up SSL/wsock helpers and hands
 * off to authd.  For PROXY-protocol listeners the PROXY v2 header is read
 * first (proxy_v2_read_cb), then complete_connection() continues the flow.
 */
static void
add_connection(struct Listener *listener, op_fde_t *F, struct sockaddr *sai, struct sockaddr *lai)
{
	s_assert(NULL != listener);

	struct Client *new_client = make_client(NULL);

	new_client->localClient->F = F;

	memcpy(&new_client->localClient->ip, sai, sizeof(struct op_sockaddr_storage));
	memcpy(&new_client->preClient->lip, lai, sizeof(struct op_sockaddr_storage));

	/* Copy address to sockhost so we have something valid for error messages */
	op_inet_ntop_sock((struct sockaddr *)&new_client->localClient->ip,
		new_client->sockhost, sizeof(new_client->sockhost));
	op_strlcpy(new_client->host, new_client->sockhost, sizeof(new_client->host));

	if(listener->sctp)
		SetSCTP(new_client);

	new_client->localClient->listener = listener;
	++listener->ref_count;

	if(listener->proxy)
	{
		/*
		 * Read the PROXY v2 header before touching SSL or authd.
		 * For SSL listeners this is essential: the PROXY header arrives
		 * before the TLS ClientHello, so ssld must not see the raw socket
		 * until the PROXY bytes have been consumed.
		 */
		op_setselect(F, OP_SELECT_READ, proxy_v2_read_cb, new_client);
		return;
	}

	complete_connection(new_client, F, listener);
}

static int
accept_sslcallback(struct Client *client_p, int status)
{
	authd_deferred_client(client_p);
	return 0; /* use default handler if status != OP_OK */
}

static int
accept_precallback(op_fde_t *F, struct sockaddr *addr, op_socklen_t addrlen, void *data)
{
	struct Listener *listener = data;
	static time_t last_oper_notice = 0;

	if(listener->ssl && (!ircd_ssl_ok || !get_ssld_count()))
	{
		op_close(F);
		return 0;
	}

	/* Reserve 10 fds for listening sockets, pipes, and other non-client descriptors. */
	if(op_get_open_fd_count() >= maxconnections - 10)
	{
		++ServerStats.is_ref;

		/* Rate-limit the warning to opers */
		if((last_oper_notice + 20) <= op_current_time())
		{
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
				"All connections in use. (%s)",
				get_listener_name(listener));
			last_oper_notice = op_current_time();
		}

		(void)op_write(F, "ERROR :All connections in use\r\n", 31);
		op_close(F);
		return 0;
	}

	/*
	 * PROXY protocol v2 listeners: the connecting address is the load
	 * balancer's IP, not the real client's IP.  We only trust the PROXY
	 * header if the LB IP is in the proxy_trusted{} list.  D-line,
	 * reject-cache, and throttle checks against the *real* client IP happen
	 * later in proxy_v2_read_cb() after we have parsed the header.
	 */
	if(listener->proxy)
	{
		if(find_trusted_proxy(addr))
			return 1; /* trusted LB — let it through unconditionally */

		/*
		 * Connection claims to be from a PROXY listener but the source
		 * IP is not in proxy_trusted{}.  Drop it silently.  We don't
		 * send an ERROR banner because it may not be an IRC client at all.
		 */
		char addrbuf[HOSTIPLEN + 1];
		op_inet_ntop_sock(addr, addrbuf, sizeof(addrbuf));
		ilog(L_MAIN,
		     "PROXY: connection from untrusted source %s on proxy listener %s -- rejected",
		     addrbuf, get_listener_name(listener));
		op_close(F);
		return 0;
	}

	struct ConfItem *aconf = find_dline(addr, addr->sa_family);

	if(aconf != NULL && (aconf->status & CONF_EXEMPTDLINE))
		return 1;

	if(aconf != NULL)
	{
		ServerStats.is_ref++;

		char buf[BUFSIZE];

		if(ConfigFileEntry.dline_with_reason)
		{
			int len = snprintf(buf, sizeof(buf), "ERROR :*** Banned: %s\r\n",
				get_user_ban_reason(aconf));

			if(len >= (int)(sizeof(buf) - 1))
			{
				buf[sizeof(buf) - 3] = '\r';
				buf[sizeof(buf) - 2] = '\n';
				buf[sizeof(buf) - 1] = '\0';
			}
		}
		else
			op_strlcpy(buf, "ERROR :You have been D-lined.\r\n", sizeof(buf));

		(void)op_write(F, buf, strlen(buf));
		op_close(F);
		return 0;
	}

	if(check_reject(F, addr))
		/* Reject without closing — socket is on the delay_exit list */
		return 0;

	if(throttle_add(addr))
	{
		(void)op_write(F, toofast, strlen(toofast));
		op_close(F);
		return 0;
	}

	return 1;
}

static void
accept_callback(op_fde_t *F, int status, struct sockaddr *addr, op_socklen_t addrlen, void *data)
{
	struct Listener *listener = data;
	struct op_sockaddr_storage lip;
	unsigned int locallen = sizeof(struct op_sockaddr_storage);

	ServerStats.is_ac++;

	if(getsockname(op_get_fd(F), (struct sockaddr *)&lip, &locallen) < 0)
	{
		/* Connection may have disappeared in the meantime */
		op_close(F);
		return;
	}

	add_connection(listener, F, addr, (struct sockaddr *)&lip);
}
