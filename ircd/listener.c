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

/* ---------- state ------------------------------------------------------- */

op_dlink_list listener_list = {};

/* ---------- forward declarations ---------------------------------------- */

static int accept_precallback(op_fde_t *F, struct sockaddr *addr, op_socklen_t addrlen, void *data);
static void accept_callback(op_fde_t *F, int status, struct sockaddr *addr, op_socklen_t addrlen, void *data);
static SSL_OPEN_CB accept_sslcallback;

/* ---------- listener management ----------------------------------------- */

static struct Listener *
make_listener(struct op_sockaddr_storage *addr)
{
	struct Listener *listener = op_malloc(sizeof(struct Listener));
	s_assert(0 != listener);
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
 * get_listener_name - return displayable listener name and port
 */
const char *
get_listener_name(const struct Listener *listener)
{
	static char buf[BUFSIZE];

	snprintf(buf, sizeof(buf), "%s[%s/%u]",
		me.name, listener->name, get_listener_port(listener));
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

		sendto_one_numeric(source_p, RPL_STATSPLINE,
			form_str(RPL_STATSPLINE), 'P',
			get_listener_port(listener),
			IsOperAdmin(source_p) ? listener->name : me.name,
			listener->ref_count, (listener->active) ? "active" : "disabled",
			listener->sctp ? " sctp" : " tcp",
			listener->ssl ? " ssl" : "");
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

	if(GET_SS_FAMILY(&listener->addr[0]) == AF_INET6)
	{
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&listener->addr[0];
		op_inet_ntop(AF_INET6, &in6->sin6_addr, listener->vhost, sizeof(listener->vhost));
	}
	else if(GET_SS_FAMILY(&listener->addr[0]) == AF_INET)
	{
		struct sockaddr_in *in = (struct sockaddr_in *)&listener->addr[0];
		op_inet_ntop(AF_INET, &in->sin_addr, listener->vhost, sizeof(listener->vhost));
	}

	if(GET_SS_FAMILY(&listener->addr[1]) == AF_INET6)
	{
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&listener->addr[1];
		op_strlcat(listener->vhost, "&", sizeof(listener->vhost));
		size_t used = strlen(listener->vhost);
		op_inet_ntop(AF_INET6, &in6->sin6_addr,
			&listener->vhost[used], sizeof(listener->vhost) - used);
	}
	else if(GET_SS_FAMILY(&listener->addr[1]) == AF_INET)
	{
		struct sockaddr_in *in = (struct sockaddr_in *)&listener->addr[1];
		op_strlcat(listener->vhost, "&", sizeof(listener->vhost));
		size_t used = strlen(listener->vhost);
		op_inet_ntop(AF_INET, &in->sin_addr,
			&listener->vhost[used], sizeof(listener->vhost) - used);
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

		for(int i = 0; i < ARRAY_SIZE(listener->addr); i++)
		{
			if(GET_SS_FAMILY(&addr[i]) != GET_SS_FAMILY(&listener->addr[i]))
				goto next;

			switch(GET_SS_FAMILY(&addr[i]))
			{
			case AF_INET:
				{
					struct sockaddr_in *in4  = (struct sockaddr_in *)&addr[i];
					struct sockaddr_in *lin4 = (struct sockaddr_in *)&listener->addr[i];

					if(in4->sin_addr.s_addr != lin4->sin_addr.s_addr ||
						in4->sin_port != lin4->sin_port)
					{
						goto next;
					}
					break;
				}

			case AF_INET6:
				{
					struct sockaddr_in6 *in6  = (struct sockaddr_in6 *)&addr[i];
					struct sockaddr_in6 *lin6 = (struct sockaddr_in6 *)&listener->addr[i];

					if(!IN6_ARE_ADDR_EQUAL(&in6->sin6_addr, &lin6->sin6_addr) ||
						in6->sin6_port != lin6->sin6_port)
					{
						goto next;
					}
					break;
				}

			default:
				break;
			}
		}

		if(listener->F == NULL)
			last_closed = listener;
		else
			return listener;

next:
		continue;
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

/*
 * add_connection - creates a client that has just connected to us on
 * the given fd.  The client is sent to the auth module for verification.
 */
static void
add_connection(struct Listener *listener, op_fde_t *F, struct sockaddr *sai, struct sockaddr *lai)
{
	s_assert(NULL != listener);

	struct Client *new_client = make_client(NULL);
	bool defer = false;

	new_client->localClient->F = F;

	memcpy(&new_client->localClient->ip, sai, sizeof(struct op_sockaddr_storage));
	memcpy(&new_client->preClient->lip, lai, sizeof(struct op_sockaddr_storage));

	/* Copy address to sockhost so we have something valid for error messages */
	op_inet_ntop_sock((struct sockaddr *)&new_client->localClient->ip,
		new_client->sockhost, sizeof(new_client->sockhost));

	op_strlcpy(new_client->host, new_client->sockhost, sizeof(new_client->host));

	if(listener->sctp)
		SetSCTP(new_client);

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

	new_client->localClient->listener = listener;

	++listener->ref_count;

	authd_initiate_client(new_client, defer);
}

static int
accept_sslcallback(struct Client *client_p, int status)
{
	authd_deferred_client(client_p);
	return 0; /* use default handler if status != OP_OK */
}

static const char *toofast = "ERROR :Reconnecting too fast, throttled.\r\n";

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

	if((maxconnections - 10) < op_get_fd(F)) /* XXX kinda bogus */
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

		op_write(F, "ERROR :All connections in use\r\n", 31);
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
			strcpy(buf, "ERROR :You have been D-lined.\r\n");

		op_write(F, buf, strlen(buf));
		op_close(F);
		return 0;
	}

	if(check_reject(F, addr))
		/* Reject without closing — socket is on the delay_exit list */
		return 0;

	if(throttle_add(addr))
	{
		op_write(F, toofast, strlen(toofast));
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
