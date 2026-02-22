/* authd/providers/opm.c - small open proxy monitor
 * Copyright (c) 2016 Elizabeth Myers <elizabeth@interlinked.me>
 * Copyright (c) 2024 ophion contributors
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice is present in all copies.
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

#include "stdinc.h"
#include "op_lib.h"
#include "defaults.h"
#include "setup.h"
#include "authd.h"
#include "notice.h"
#include "provider.h"

/* ---------- constants --------------------------------------------------- */

#define SELF_PID	(opm_provider.id)
#define OPM_READSIZE	128

/* ---------- types ------------------------------------------------------- */

typedef enum
{
	PROTO_NONE,
	PROTO_SOCKS4,
	PROTO_SOCKS5,
	PROTO_HTTP_CONNECT,
	PROTO_HTTPS_CONNECT,
} protocol_t;

typedef enum
{
	LISTEN_IPV4,
	LISTEN_IPV6,
	LISTEN_LAST,
} listen_idx_t;

/* opm_scan_t is forward-declared because opm_proxy_t holds a callback
 * that receives a pointer to it. */
typedef struct opm_scan opm_scan_t;
typedef void (*opm_callback_t)(opm_scan_t *);

/* A configured proxy scanner */
typedef struct
{
	char note[16];
	protocol_t proto;
	uint16_t port;
	bool ssl;		/* Connect to proxy via TLS */
	bool ipv6;		/* Proxy supports IPv6 */

	opm_callback_t callback;

	op_dlink_node node;
} opm_proxy_t;

/* A listener we bind so proxies can call back to us */
typedef struct
{
	char ip[HOSTIPLEN];
	uint16_t port;
	struct op_sockaddr_storage addr;
	op_fde_t *F;
} opm_listener_t;

/* Per-client OPM state */
typedef struct
{
	op_dlink_list scans;	/* In-flight opm_scan_t list */
	bool in_progress;
} opm_lookup_t;

/* One active probe targeting a single proxy protocol/port */
typedef struct opm_scan
{
	struct auth_client *auth;
	op_fde_t *F;

	opm_proxy_t *proxy;		/* Scanner configuration */
	opm_listener_t *listener;	/* Listener the proxy should call back */

	op_dlink_node node;
} opm_scan_t;

/* ---------- forward declarations ---------------------------------------- */

static ACCB accept_opm;
static PF read_opm_reply;
static CNCB opm_connected;

static void opm_cancel(struct auth_client *auth);
static bool create_listener(const char *ip, uint16_t port);

/* ---------- state ------------------------------------------------------- */

/* Proxies that we scan for */
static op_dlink_list proxy_scanners;

/* IPv4 and IPv6 listeners */
static opm_listener_t listeners[LISTEN_LAST];

static int  opm_timeout = OPM_TIMEOUT_DEFAULT;
static bool opm_enable  = false;

/* ---------- helpers ----------------------------------------------------- */

static inline protocol_t
get_protocol_from_string(const char *str)
{
	if(strcasecmp(str, "socks4") == 0)
		return PROTO_SOCKS4;
	else if(strcasecmp(str, "socks5") == 0)
		return PROTO_SOCKS5;
	else if(strcasecmp(str, "httpconnect") == 0)
		return PROTO_HTTP_CONNECT;
	else if(strcasecmp(str, "httpsconnect") == 0)
		return PROTO_HTTPS_CONNECT;
	else
		return PROTO_NONE;
}

static inline opm_proxy_t *
find_proxy_scanner(protocol_t proto, uint16_t port)
{
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, proxy_scanners.head)
	{
		opm_proxy_t *proxy = ptr->data;

		if(proxy->proto == proto && proxy->port == port)
			return proxy;
	}

	return NULL;
}

/* ---------- accept callback --------------------------------------------- */

/* This is called when an open proxy connects back to us */
static void
read_opm_reply(op_fde_t *F, void *data)
{
	struct auth_client *auth = data;
	char readbuf[OPM_READSIZE];
	ssize_t len;

	lop_assert(auth != NULL);
	opm_lookup_t *lookup = get_provider_data(auth, SELF_PID);
	lop_assert(lookup != NULL);

	if((len = op_read(F, readbuf, sizeof(readbuf))) < 0 && op_ignore_errno(errno))
	{
		op_setselect(F, OP_SELECT_READ, read_opm_reply, auth);
		return;
	}
	else if(len <= 0)
	{
		op_close(F);
		return;
	}

	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, proxy_scanners.head)
	{
		opm_proxy_t *proxy = ptr->data;

		if(strncmp(proxy->note, readbuf, strlen(proxy->note)) == 0)
		{
			op_dlink_node *ptr2, *nptr;

			/* Cancel all outstanding scans */
			OP_DLINK_FOREACH_SAFE(ptr2, nptr, lookup->scans.head)
			{
				opm_scan_t *scan = ptr2->data;

				op_close(scan->F);
				op_free(scan);
			}

			op_free(lookup);

			reject_client(auth, SELF_PID, readbuf, "Open proxy detected");
			break;
		}
	}

	op_close(F);
}

static void
accept_opm(op_fde_t *F, int status, struct sockaddr *addr, op_socklen_t len, void *data)
{
	opm_listener_t *listener = data;
	struct op_sockaddr_storage localaddr;
	unsigned int llen = sizeof(struct op_sockaddr_storage);
	op_dictionary_iter iter;

	if(status != 0 || listener == NULL)
	{
		op_close(F);
		return;
	}

	if(getsockname(op_get_fd(F), (struct sockaddr *)&localaddr, &llen))
	{
		/* Client may have disappeared after accept */
		op_close(F);
		return;
	}

	/* Correlate the incoming connection with a pending auth client */
	struct auth_client *auth = NULL;

	OP_DICTIONARY_FOREACH(auth, &iter, auth_clients)
	{
		if(GET_SS_FAMILY(&auth->c_addr) != GET_SS_FAMILY(&localaddr))
			continue;

		switch(GET_SS_FAMILY(&localaddr))
		{
		case AF_INET:
			{
				struct sockaddr_in *s = (struct sockaddr_in *)&localaddr;
				struct sockaddr_in *c = (struct sockaddr_in *)&auth->c_addr;

				if(s->sin_addr.s_addr == c->sin_addr.s_addr)
				{
					op_setselect(F, OP_SELECT_READ, read_opm_reply, auth);
					return;
				}
				break;
			}
		case AF_INET6:
			{
				struct sockaddr_in6 *s = (struct sockaddr_in6 *)&localaddr;
				struct sockaddr_in6 *c = (struct sockaddr_in6 *)&auth->c_addr;

				if(IN6_ARE_ADDR_EQUAL(&s->sin6_addr, &c->sin6_addr))
				{
					op_setselect(F, OP_SELECT_READ, read_opm_reply, auth);
					return;
				}
				break;
			}
		default:
			warn_opers(L_CRIT, "OPM: unknown address family in accept callback");
			exit(EX_PROVIDER_ERROR);
		}
	}

	/* No matching client found */
	op_close(F);
}

/* ---------- proxy scanners ---------------------------------------------- */

static void
opm_connected(op_fde_t *F, int error, void *data)
{
	opm_scan_t *scan = data;
	opm_proxy_t *proxy = scan->proxy;
	struct auth_client *auth = scan->auth;
	opm_lookup_t *lookup = get_provider_data(auth, SELF_PID);

	if(error || !opm_enable)
		goto end;

	switch(GET_SS_FAMILY(&auth->c_addr))
	{
	case AF_INET:
		if(listeners[LISTEN_IPV4].F == NULL)
			/* They cannot respond to us */
			goto end;

		break;
	case AF_INET6:
		if(!proxy->ipv6)
			/* Proxy does not support IPv6 */
			goto end;

		if(listeners[LISTEN_IPV6].F == NULL)
			/* They cannot respond to us */
			goto end;

		break;
	default:
		goto end;
	}

	proxy->callback(scan);

end:
	op_close(scan->F);
	op_dlinkDelete(&scan->node, &lookup->scans);
	op_free(scan);
}

static void
socks4_connected(opm_scan_t *scan)
{
	uint8_t sendbuf[9];
	uint8_t *c = sendbuf;

	memcpy(c, "\x04\x01", 2); c += 2; /* SOCKS4 connect command */
	memcpy(c, &(((struct sockaddr_in *)&scan->listener->addr)->sin_port), 2); c += 2;
	memcpy(c, &(((struct sockaddr_in *)&scan->listener->addr)->sin_addr.s_addr), 4); c += 4;
	*c = '\x00'; /* no userid */

	if(op_write(scan->F, sendbuf, sizeof(sendbuf)) < 0)
		return;

	if(op_write(scan->F, scan->proxy->note, strlen(scan->proxy->note) + 1) < 0)
		return;
}

static void
socks5_connected(opm_scan_t *scan)
{
	struct auth_client *auth = scan->auth;
	uint8_t sendbuf[25];
	uint8_t *c = sendbuf;

	/* Version header (3 bytes) + connect request header (3 bytes) */
	memcpy(c, "\x05\x01\x00\x05\x01\x00", 6); c += 6;

	switch(GET_SS_FAMILY(&auth->c_addr))
	{
	case AF_INET:
		*(c++) = '\x01'; /* IPv4 address type */
		memcpy(c, &(((struct sockaddr_in *)&scan->listener->addr)->sin_addr.s_addr), 4); c += 4;
		memcpy(c, &(((struct sockaddr_in *)&scan->listener->addr)->sin_port), 2); c += 2;
		break;
	case AF_INET6:
		*(c++) = '\x04'; /* IPv6 address type */
		memcpy(c, ((struct sockaddr_in6 *)&scan->listener->addr)->sin6_addr.s6_addr, 16); c += 16;
		memcpy(c, &(((struct sockaddr_in6 *)&scan->listener->addr)->sin6_port), 2); c += 2;
		break;
	default:
		return;
	}

	if(op_write(scan->F, sendbuf, (size_t)(c - sendbuf)) <= 0)
		return;

	if(op_write(scan->F, scan->proxy->note, strlen(scan->proxy->note) + 1) <= 0)
		return;
}

static void
http_connect_connected(opm_scan_t *scan)
{
	char sendbuf[128];

	snprintf(sendbuf, sizeof(sendbuf), "CONNECT %s:%hu HTTP/1.0\r\n\r\n",
		scan->listener->ip, scan->listener->port);

	if(op_write(scan->F, sendbuf, strlen(sendbuf)) <= 0)
		return;

	if(op_write(scan->F, scan->proxy->note, strlen(scan->proxy->note) + 1) <= 0)
		return;

	/* MikroTik routers require this as a separate write */
	if(op_write(scan->F, "\r\n", 2) <= 0)
		return;
}

/* ---------- connection management --------------------------------------- */

static inline void
establish_connection(struct auth_client *auth, opm_proxy_t *proxy)
{
	opm_lookup_t *lookup = get_provider_data(auth, SELF_PID);

	lop_assert(lookup != NULL);

	opm_listener_t *listener;

	if(GET_SS_FAMILY(&auth->c_addr) == AF_INET6)
	{
		if(proxy->proto == PROTO_SOCKS4)
			/* SOCKS4 does not support IPv6 */
			return;

		listener = &listeners[LISTEN_IPV6];
	}
	else
		listener = &listeners[LISTEN_IPV4];

	if(listener->F == NULL)
		/* No listener available to receive the callback */
		return;

	struct op_sockaddr_storage c_a = auth->c_addr;	/* Client address */
	struct op_sockaddr_storage l_a = listener->addr;	/* Outbound bind address */

	opm_scan_t *scan = op_malloc(sizeof(opm_scan_t));
	scan->auth = auth;
	scan->proxy = proxy;
	scan->listener = listener;

	if((scan->F = op_socket(GET_SS_FAMILY(&auth->c_addr), SOCK_STREAM, 0, proxy->note)) == NULL)
	{
		warn_opers(L_WARN, "OPM: cannot create socket for scan (%s): %s",
			proxy->note, strerror(errno));
		op_free(scan);
		return;
	}

	/* Disable Nagle — buffering can interfere with proxy detection */
	const int one = 1;
	(void)setsockopt(op_get_fd(scan->F), IPPROTO_TCP, TCP_NODELAY,
		(const char *)&one, sizeof(one));

	SET_SS_PORT(&l_a, 0);
	SET_SS_PORT(&c_a, htons(proxy->port));

	op_dlinkAdd(scan, &scan->node, &lookup->scans);

	if(!proxy->ssl)
		op_connect_tcp(scan->F,
			(struct sockaddr *)&c_a,
			(struct sockaddr *)&l_a,
			opm_connected, scan, opm_timeout);
	else
		op_connect_tcp_ssl(scan->F,
			(struct sockaddr *)&c_a,
			(struct sockaddr *)&l_a,
			opm_connected, scan, opm_timeout);
}

static bool
create_listener(const char *ip, uint16_t port)
{
	struct op_sockaddr_storage addr;
	op_dictionary_iter iter;

	if(!op_inet_pton_sock(ip, &addr))
	{
		warn_opers(L_CRIT, "OPM: invalid listener address: %s:%hu", ip, port);
		exit(EX_PROVIDER_ERROR);
	}

	SET_SS_PORT(&addr, htons(port));

	opm_listener_t *listener;

	if(GET_SS_FAMILY(&addr) == AF_INET6)
	{
		listener = &listeners[LISTEN_IPV6];

		struct sockaddr_in6 *a1 = (struct sockaddr_in6 *)&addr;
		struct sockaddr_in6 *a2 = (struct sockaddr_in6 *)&listener->addr;

		if(IN6_ARE_ADDR_EQUAL(&a1->sin6_addr, &a2->sin6_addr) &&
			GET_SS_PORT(&addr) == GET_SS_PORT(&listener->addr) &&
			listener->F != NULL)
			return false;
	}
	else
	{
		listener = &listeners[LISTEN_IPV4];

		struct sockaddr_in *a1 = (struct sockaddr_in *)&addr;
		struct sockaddr_in *a2 = (struct sockaddr_in *)&listener->addr;

		if(a1->sin_addr.s_addr == a2->sin_addr.s_addr &&
			GET_SS_PORT(&addr) == GET_SS_PORT(&listener->addr) &&
			listener->F != NULL)
			return false;
	}

	op_fde_t *F = op_socket(GET_SS_FAMILY(&addr), SOCK_STREAM, 0, "OPM listener socket");

	if(F == NULL)
	{
		warn_opers(L_CRIT, "OPM: cannot create listener socket: %s", strerror(errno));
		exit(EX_PROVIDER_ERROR);
	}

	const int one = 1;

	if(setsockopt(op_get_fd(F), SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one)))
	{
		warn_opers(L_CRIT, "OPM: cannot set SO_REUSEADDR: %s", strerror(errno));
		exit(EX_PROVIDER_ERROR);
	}

	if(bind(op_get_fd(F), (struct sockaddr *)&addr, GET_SS_LEN(&addr)))
	{
		warn_opers(L_WARN, "OPM: cannot bind listener socket: %s", strerror(errno));
		op_close(F);
		return false;
	}

	if(op_listen(F, SOMAXCONN, false)) /* deferred accept would interfere with detection */
	{
		warn_opers(L_WARN, "OPM: cannot listen on socket: %s", strerror(errno));
		op_close(F);
		return false;
	}

	/* Replace any existing listener */
	if(listener->F != NULL)
		op_close(listener->F);

	listener->F = F;

	/* Cancel clients bound to the old listener */
	struct auth_client *auth;

	OP_DICTIONARY_FOREACH(auth, &iter, auth_clients)
	{
		opm_cancel(auth);
		/* auth is now invalid as we have no reference */
	}

	op_strlcpy(listener->ip, ip, sizeof(listener->ip));
	listener->port = port;
	listener->addr = addr;

	opm_enable = true;
	op_accept_tcp(listener->F, NULL, accept_opm, listener);
	return true;
}

/* ---------- provider lifecycle ------------------------------------------ */

static void
opm_scan(struct auth_client *auth)
{
	op_dlink_node *ptr;

	lop_assert(auth != NULL);

	opm_lookup_t *lookup = get_provider_data(auth, SELF_PID);
	set_provider_timeout_relative(auth, SELF_PID, opm_timeout);

	lookup->in_progress = true;

	OP_DLINK_FOREACH(ptr, proxy_scanners.head)
	{
		opm_proxy_t *proxy = ptr->data;
		establish_connection(auth, proxy);
	}

	notice_client(auth->cid, "*** Scanning for open proxies...");
}

/* Called each time another provider completes while opm is still running */
static void
opm_initiate(struct auth_client *auth, uint32_t provider)
{
	opm_lookup_t *lookup = get_provider_data(auth, SELF_PID);

	lop_assert(provider != SELF_PID);
	lop_assert(!is_provider_done(auth, SELF_PID));
	lop_assert(op_dlink_list_length(&proxy_scanners) > 0);

	if(lookup == NULL || lookup->in_progress)
		return;

	if(run_after_provider(auth, "rdns"))
		/* Start scanning once rdns is finished (or not loaded) */
		opm_scan(auth);
}

static bool
opm_start(struct auth_client *auth)
{
	lop_assert(get_provider_data(auth, SELF_PID) == NULL);

	if(!opm_enable || op_dlink_list_length(&proxy_scanners) == 0)
	{
		/* Nothing to do */
		provider_done(auth, SELF_PID);
		return true;
	}

	auth_client_ref(auth);

	set_provider_data(auth, SELF_PID, op_malloc(sizeof(opm_lookup_t)));

	if(run_after_provider(auth, "rdns"))
		/* Start scanning once rdns is finished (or not loaded) */
		opm_scan(auth);

	return true;
}

static void
opm_cancel(struct auth_client *auth)
{
	opm_lookup_t *lookup = get_provider_data(auth, SELF_PID);

	if(lookup != NULL)
	{
		op_dlink_node *ptr, *nptr;

		notice_client(auth->cid, "*** Did not detect open proxies");

		OP_DLINK_FOREACH_SAFE(ptr, nptr, lookup->scans.head)
		{
			opm_scan_t *scan = ptr->data;

			op_close(scan->F);
			op_free(scan);
		}

		op_free(lookup);

		set_provider_data(auth, SELF_PID, NULL);
		set_provider_timeout_absolute(auth, SELF_PID, 0);
		provider_done(auth, SELF_PID);

		auth_client_unref(auth);
	}
}

static void
opm_destroy(void)
{
	struct auth_client *auth;
	op_dictionary_iter iter;

	OP_DICTIONARY_FOREACH(auth, &iter, auth_clients)
	{
		opm_cancel(auth);
		/* auth is now invalid as we have no reference */
	}
}

/* ---------- config handlers --------------------------------------------- */

static void
add_conf_opm_timeout(const char *key __unused, int parc __unused, const char **parv)
{
	char *end;
	long timeout = strtol(parv[0], &end, 10);

	if(*end != '\0' || timeout < 0)
	{
		warn_opers(L_CRIT, "OPM: opm_timeout is invalid (value: %s)", parv[0]);
		return;
	}

	opm_timeout = (int)timeout;
}

static void
set_opm_enabled(const char *key __unused, int parc __unused, const char **parv)
{
	bool enable = (*parv[0] == '1');

	if(!enable)
	{
		if(listeners[LISTEN_IPV4].F != NULL || listeners[LISTEN_IPV6].F != NULL)
		{
			struct auth_client *auth;
			op_dictionary_iter iter;

			if(listeners[LISTEN_IPV4].F != NULL)
				op_close(listeners[LISTEN_IPV4].F);

			if(listeners[LISTEN_IPV6].F != NULL)
				op_close(listeners[LISTEN_IPV6].F);

			listeners[LISTEN_IPV4].F = listeners[LISTEN_IPV6].F = NULL;

			OP_DICTIONARY_FOREACH(auth, &iter, auth_clients)
			{
				opm_cancel(auth);
				/* auth is now invalid as we have no reference */
			}
		}
	}
	else
	{
		if(listeners[LISTEN_IPV4].ip[0] != '\0' && listeners[LISTEN_IPV4].port != 0)
		{
			if(listeners[LISTEN_IPV4].F == NULL)
				/* Pre-configured address: re-establish the listener */
				create_listener(listeners[LISTEN_IPV4].ip, listeners[LISTEN_IPV4].port);
		}

		if(listeners[LISTEN_IPV6].ip[0] != '\0' && listeners[LISTEN_IPV6].port != 0)
		{
			if(listeners[LISTEN_IPV6].F == NULL)
				/* Pre-configured address: re-establish the listener */
				create_listener(listeners[LISTEN_IPV6].ip, listeners[LISTEN_IPV6].port);
		}
	}

	opm_enable = enable;
}

static void
set_opm_listener(const char *key __unused, int parc __unused, const char **parv)
{
	char *end;
	long iport = strtol(parv[1], &end, 10);

	if(*end != '\0' || iport <= 0 || iport > 65535)
	{
		warn_opers(L_CRIT, "OPM: invalid listener port: %s:%s", parv[0], parv[1]);
		exit(EX_PROVIDER_ERROR);
	}

	create_listener(parv[0], (uint16_t)iport);
}

static void
create_opm_scanner(const char *key __unused, int parc __unused, const char **parv)
{
	char *end;
	long iport = strtol(parv[1], &end, 10);

	if(*end != '\0' || iport <= 0 || iport > 65535)
	{
		warn_opers(L_CRIT, "OPM: invalid scanner port: %s (port %s)", parv[0], parv[1]);
		exit(EX_PROVIDER_ERROR);
	}

	opm_proxy_t *proxy = op_malloc(sizeof(opm_proxy_t));
	proxy->port = (uint16_t)iport;

	switch((proxy->proto = get_protocol_from_string(parv[0])))
	{
	case PROTO_SOCKS4:
		snprintf(proxy->note, sizeof(proxy->note), "socks4:%hu", proxy->port);
		proxy->ssl = false;
		proxy->callback = socks4_connected;
		break;
	case PROTO_SOCKS5:
		snprintf(proxy->note, sizeof(proxy->note), "socks5:%hu", proxy->port);
		proxy->ssl = false;
		proxy->callback = socks5_connected;
		break;
	case PROTO_HTTP_CONNECT:
		snprintf(proxy->note, sizeof(proxy->note), "httpconnect:%hu", proxy->port);
		proxy->ssl = false;
		proxy->callback = http_connect_connected;
		break;
	case PROTO_HTTPS_CONNECT:
		snprintf(proxy->note, sizeof(proxy->note), "httpsconnect:%hu", proxy->port);
		proxy->ssl = true;
		proxy->callback = http_connect_connected;
		break;
	default:
		warn_opers(L_CRIT, "OPM: unknown proxy protocol: %s (port %hu)", parv[0], proxy->port);
		op_free(proxy);
		exit(EX_PROVIDER_ERROR);
	}

	if(find_proxy_scanner(proxy->proto, proxy->port) != NULL)
	{
		warn_opers(L_CRIT, "OPM: duplicate scanner: %s (port %hu)", parv[0], proxy->port);
		op_free(proxy);
		return;
	}

	op_dlinkAdd(proxy, &proxy->node, &proxy_scanners);
}

static void
delete_opm_scanner(const char *key __unused, int parc __unused, const char **parv)
{
	protocol_t proto = get_protocol_from_string(parv[0]);
	char *end;
	long iport = strtol(parv[1], &end, 10);
	op_dictionary_iter iter;

	if(*end != '\0' || iport <= 0 || iport > 65535)
	{
		warn_opers(L_CRIT, "OPM: invalid scanner to delete: %s (port %s)", parv[0], parv[1]);
		exit(EX_PROVIDER_ERROR);
	}

	if(proto == PROTO_NONE)
	{
		warn_opers(L_CRIT, "OPM: unknown proxy protocol to delete: %s (port %ld)", parv[0], iport);
		exit(EX_PROVIDER_ERROR);
	}

	opm_proxy_t *proxy = find_proxy_scanner(proto, (uint16_t)iport);

	if(proxy == NULL)
	{
		warn_opers(L_CRIT, "OPM: cannot find scanner to delete: %s (port %ld)", parv[0], iport);
		exit(EX_PROVIDER_ERROR);
	}

	/* Abort any in-flight scans using this proxy */
	struct auth_client *auth;

	OP_DICTIONARY_FOREACH(auth, &iter, auth_clients)
	{
		opm_lookup_t *lookup = get_provider_data(auth, SELF_PID);

		if(lookup == NULL)
			continue;

		auth_client_ref(auth);

		op_dlink_node *ptr;

		OP_DLINK_FOREACH(ptr, lookup->scans.head)
		{
			opm_scan_t *scan = ptr->data;

			if(scan->proxy->port == proxy->port && scan->proxy->proto == proxy->proto)
			{
				op_dlinkDelete(&scan->node, &lookup->scans);
				op_free(scan);

				if(op_dlink_list_length(&lookup->scans) == 0)
					opm_cancel(auth);

				break;
			}
		}

		auth_client_unref(auth);
	}

	op_dlinkDelete(&proxy->node, &proxy_scanners);
	op_free(proxy);

	if(op_dlink_list_length(&proxy_scanners) == 0)
		opm_enable = false;
}

static void
delete_opm_scanner_all(const char *key __unused, int parc __unused, const char **parv __unused)
{
	op_dlink_node *ptr, *nptr;
	op_dictionary_iter iter;

	OP_DLINK_FOREACH_SAFE(ptr, nptr, proxy_scanners.head)
	{
		op_free(ptr->data);
		op_dlinkDelete(ptr, &proxy_scanners);
	}

	struct auth_client *auth;

	OP_DICTIONARY_FOREACH(auth, &iter, auth_clients)
	{
		opm_cancel(auth);
		/* auth is now invalid as we have no reference */
	}

	opm_enable = false;
}

static void
delete_opm_listener_all(const char *key __unused, int parc __unused, const char **parv __unused)
{
	if(listeners[LISTEN_IPV4].F != NULL)
		op_close(listeners[LISTEN_IPV4].F);

	if(listeners[LISTEN_IPV6].F != NULL)
		op_close(listeners[LISTEN_IPV6].F);

	memset(&listeners, 0, sizeof(listeners));
}

/* ---------- provider registration --------------------------------------- */

struct auth_opts_handler opm_options[] =
{
	{ "opm_timeout",          1, add_conf_opm_timeout    },
	{ "opm_enabled",          1, set_opm_enabled         },
	{ "opm_listener",         2, set_opm_listener        },
	{ "opm_listener_del_all", 0, delete_opm_listener_all },
	{ "opm_scanner",          2, create_opm_scanner      },
	{ "opm_scanner_del",      2, delete_opm_scanner      },
	{ "opm_scanner_del_all",  0, delete_opm_scanner_all  },
	{ NULL, 0, NULL },
};

struct auth_provider opm_provider =
{
	.name         = "opm",
	.letter       = 'O',
	.destroy      = opm_destroy,
	.start        = opm_start,
	.cancel       = opm_cancel,
	.timeout      = opm_cancel,
	.completed    = opm_initiate,
	.opt_handlers = opm_options,
};
