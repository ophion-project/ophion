/*
 *  Ophion IRC Daemon
 *  sslproc.c: Interface to the ssld TLS helper daemon.
 *  Copyright (C) 2007 Aaron Sethman <androsyn@ratbox.org>
 *  Copyright (C) 2007 ircd-ratbox development team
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
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301
 *  USA
 */

#include <op_lib.h>
#include "stdinc.h"

#include "s_conf.h"
#include "logger.h"
#include "listener.h"
#include "sslproc.h"
#include "s_serv.h"
#include "ircd.h"
#include "hash.h"
#include "client.h"
#include "send.h"
#include "packet.h"
#include "certfp.h"

static void ssl_read_ctl(op_fde_t * F, void *data);
static int ssld_count;

static char tmpbuf[READBUF_SIZE];

#define MAXPASSFD 4
#define READSIZE 1024
typedef struct _ssl_ctl_buf
{
	op_dlink_node node;
	char *buf;
	size_t buflen;
	op_fde_t *F[MAXPASSFD];
	int nfds;
} ssl_ctl_buf_t;


struct _ssl_ctl
{
	op_dlink_node node;
	int cli_count;
	op_fde_t *F;
	op_fde_t *P;
	pid_t pid;
	op_dlink_list readq;
	op_dlink_list writeq;
	uint8_t shutdown;
	uint8_t dead;
	char version[256];
};

static void ssld_update_config_one(ssl_ctl_t *ctl);
static void send_new_ssl_certs_one(ssl_ctl_t * ctl);
static void send_certfp_method(ssl_ctl_t *ctl);


static op_dlink_list ssl_daemons;

static inline uint32_t
buf_to_uint32(const char *buf)
{
	uint32_t x;
	memcpy(&x, buf, sizeof(x));
	return x;
}

static inline void
uint32_to_buf(char *buf, uint32_t x)
{
	memcpy(buf, &x, sizeof(x));
}

static ssl_ctl_t *
allocate_ssl_daemon(op_fde_t * F, op_fde_t * P, int pid)
{
	ssl_ctl_t *ctl;

	if(F == NULL || pid < 0)
		return NULL;
	ctl = op_malloc(sizeof(ssl_ctl_t));
	ctl->F = F;
	ctl->P = P;
	ctl->pid = pid;
	ssld_count++;
	op_dlinkAdd(ctl, &ctl->node, &ssl_daemons);
	return ctl;
}

static void
free_ssl_daemon(ssl_ctl_t * ctl)
{
	op_dlink_node *ptr, *next;
	ssl_ctl_buf_t *ctl_buf;
	int x;
	if(ctl->cli_count)
		return;

	/* op_dlink_node is embedded inside ssl_ctl_buf_t; op_free(ctl_buf) frees
	 * the node itself.  Must use the SAFE variant so that ptr->next is
	 * captured before the body frees the node it lives in. */
	OP_DLINK_FOREACH_SAFE(ptr, next, ctl->readq.head)
	{
		ctl_buf = ptr->data;
		for(x = 0; x < ctl_buf->nfds; x++)
			op_close(ctl_buf->F[x]);

		op_free(ctl_buf->buf);
		op_free(ctl_buf);
	}

	OP_DLINK_FOREACH_SAFE(ptr, next, ctl->writeq.head)
	{
		ctl_buf = ptr->data;
		for(x = 0; x < ctl_buf->nfds; x++)
			op_close(ctl_buf->F[x]);

		op_free(ctl_buf->buf);
		op_free(ctl_buf);
	}
	op_close(ctl->F);
	op_close(ctl->P);
	op_dlinkDelete(&ctl->node, &ssl_daemons);
	op_free(ctl);
}

static char *ssld_path;

static int ssld_spin_count = 0;
static time_t last_spin;
static int ssld_wait = 0;


void
restart_ssld(void)
{
	op_dlink_node *ptr, *next;
	ssl_ctl_t *ctl;

	OP_DLINK_FOREACH_SAFE(ptr, next, ssl_daemons.head)
	{
		ctl = ptr->data;
		if(ctl->dead)
			continue;
		if(ctl->shutdown)
			continue;
		ctl->shutdown = 1;
		ssld_count--;
		if(!ctl->cli_count)
		{
			op_kill(ctl->pid, SIGKILL);
			free_ssl_daemon(ctl);
		}
	}

	ssld_spin_count = 0;
	last_spin = 0;
	ssld_wait = 0;
	start_ssldaemon(ServerInfo.ssld_count);
}

static void
ssl_killall(void)
{
	op_dlink_node *ptr, *next;
	ssl_ctl_t *ctl;
	OP_DLINK_FOREACH_SAFE(ptr, next, ssl_daemons.head)
	{
		ctl = ptr->data;
		if(ctl->dead)
			continue;
		ctl->dead = 1;
		if(!ctl->shutdown)
			ssld_count--;
		op_kill(ctl->pid, SIGKILL);
		if(!ctl->cli_count)
			free_ssl_daemon(ctl);
	}
}

static void
ssl_dead(ssl_ctl_t * ctl)
{
	if(ctl->dead)
		return;

	ctl->dead = 1;
	op_kill(ctl->pid, SIGKILL);

	if(!ctl->shutdown)
	{
		ssld_count--;
		ilog(L_MAIN, "ssld helper died - attempting to restart");
		sendto_realops_snomask(SNO_GENERAL, L_ALL, "ssld helper died - attempting to restart");
		start_ssldaemon(1);
	}
}

/*
 * ssl_do_pipe - keepalive write to the parent-pipe end.
 *
 * Sends a dummy byte to the pipe so the ssld helper can detect when the
 * ircd process exits (EOF on the read side).  Called on both the initial
 * registration and on every subsequent read-ready event.
 */
static void
ssl_do_pipe(op_fde_t * F, void *data)
{
	int retlen;
	ssl_ctl_t *ctl = data;
	retlen = op_write(F, "0", 1);
	if(retlen == 0 || (retlen < 0 && !op_ignore_errno(errno)))
	{
		ssl_dead(ctl);
		return;
	}
	op_setselect(F, OP_SELECT_READ, ssl_do_pipe, data);
}

static void
restart_ssld_event(void *unused)
{
	ssld_spin_count = 0;
	last_spin = 0;
	ssld_wait = 0;
	if(ServerInfo.ssld_count > get_ssld_count())
	{
		int start = ServerInfo.ssld_count - get_ssld_count();
		ilog(L_MAIN, "Attempting to restart ssld processes");
		sendto_realops_snomask(SNO_GENERAL, L_ALL, "Attempting to restart ssld processes");
		start_ssldaemon(start);
	}
}

int
start_ssldaemon(int count)
{
	op_fde_t *F1, *F2;
	op_fde_t *P1, *P2;
#ifdef _WIN32
	const char *suffix = ".exe";
#else
	const char *suffix = "";
#endif

	char fullpath[PATH_MAX + 1];
	char fdarg[6];
	const char *parv[2];
	char buf[128];
	char s_pid[10];
	pid_t pid;
	int started = 0, i;

	if(ssld_wait)
		return 0;

	if(ssld_spin_count > 20 && (op_current_time() - last_spin < 5))
	{
		ilog(L_MAIN, "ssld helper is spinning - will attempt to restart in 1 minute");
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
				       "ssld helper is spinning - will attempt to restart in 1 minute");
		op_event_add("restart_ssld_event", restart_ssld_event, NULL, 60);
		ssld_wait = 1;
		return 0;
	}

	ssld_spin_count++;
	last_spin = op_current_time();

	if(ssld_path == NULL)
	{
		snprintf(fullpath, sizeof(fullpath), "%s%cssld%s", ircd_paths[IRCD_PATH_LIBEXEC], OP_PATH_SEPARATOR, suffix);

		if(access(fullpath, X_OK) == -1)
		{
			snprintf(fullpath, sizeof(fullpath), "%s%cbin%cssld%s",
				    ConfigFileEntry.dpath, OP_PATH_SEPARATOR, OP_PATH_SEPARATOR, suffix);
			if(access(fullpath, X_OK) == -1)
			{
				ilog(L_MAIN,
				     "Unable to execute ssld%s in %s or %s/bin",
				     suffix, ircd_paths[IRCD_PATH_LIBEXEC], ConfigFileEntry.dpath);
				return 0;
			}
		}
		ssld_path = op_strdup(fullpath);
	}
	op_strlcpy(buf, "-ircd ssld daemon", sizeof(buf));
	parv[0] = buf;
	parv[1] = NULL;

	for(i = 0; i < count; i++)
	{
		ssl_ctl_t *ctl;
		if(op_socketpair(AF_UNIX, SOCK_DGRAM, 0, &F1, &F2, "SSL/TLS handle passing socket") == -1)
		{
			ilog(L_MAIN, "Unable to create ssld - op_socketpair failed: %s", strerror(errno));
			return started;
		}

		op_set_buffers(F1, READBUF_SIZE);
		op_set_buffers(F2, READBUF_SIZE);
		snprintf(fdarg, sizeof(fdarg), "%d", op_get_fd(F2));
		op_setenv("CTL_FD", fdarg, 1);
		if(op_pipe(&P1, &P2, "SSL/TLS pipe") == -1)
		{
			ilog(L_MAIN, "Unable to create ssld - op_pipe failed: %s", strerror(errno));
			return started;
		}
		snprintf(fdarg, sizeof(fdarg), "%d", op_get_fd(P1));
		op_setenv("CTL_PIPE", fdarg, 1);
		snprintf(s_pid, sizeof(s_pid), "%d", (int)getpid());
		op_setenv("CTL_PPID", s_pid, 1);
#ifdef _WIN32
		SetHandleInformation((HANDLE) op_get_fd(F2), HANDLE_FLAG_INHERIT, 1);
		SetHandleInformation((HANDLE) op_get_fd(P1), HANDLE_FLAG_INHERIT, 1);
#else
		/* op_socketpair() sets SOCK_CLOEXEC for safety in the parent, but the
		 * child (ssld) must inherit CTL_FD across exec().  Clear it now.
		 * CTL_PIPE (op_pipe) is created without O_CLOEXEC and needs no fix. */
		{
			int _f = op_get_fd(F2);
			int _fl = fcntl(_f, F_GETFD);
			if(_fl != -1)
				(void)fcntl(_f, F_SETFD, _fl & ~FD_CLOEXEC);
		}
#endif

		pid = op_spawn_process(ssld_path, (const char **) parv);
		if(pid == -1)
		{
			ilog(L_MAIN, "Unable to create ssld: %s\n", strerror(errno));
			op_close(F1);
			op_close(F2);
			op_close(P1);
			op_close(P2);
			return started;
		}
		started++;
		op_close(F2);
		op_close(P1);
		ctl = allocate_ssl_daemon(F1, P2, pid);
		if(ircd_ssl_ok)
			ssld_update_config_one(ctl);
		ssl_read_ctl(ctl->F, ctl);
		ssl_do_pipe(P2, ctl);

	}
	return started;
}

static void
ssl_process_open_fd(ssl_ctl_t * ctl, ssl_ctl_buf_t * ctl_buf)
{
	struct Client *client_p;
	uint32_t fd;

	if(ctl_buf->buflen < 5)
	{
		ilog(L_SSL, "ssl_process_open_fd: short message (len=%zu, need 5)", ctl_buf->buflen);
		return;
	}

	fd = buf_to_uint32(&ctl_buf->buf[1]);
	client_p = find_cli_connid_hash(fd);
	if(client_p == NULL || client_p->localClient == NULL)
		return;

	if(client_p->localClient->ssl_callback)
	{
		SSL_OPEN_CB *hdl = client_p->localClient->ssl_callback;

		client_p->localClient->ssl_callback = NULL;

		hdl(client_p, OP_OK);
	}
}

static void
ssl_process_dead_fd(ssl_ctl_t * ctl, ssl_ctl_buf_t * ctl_buf)
{
	struct Client *client_p;
	char reason[256];
	uint32_t fd;

	if(ctl_buf->buflen < 6)
	{
		ilog(L_SSL, "ssl_process_dead_fd: short message (len=%zu, need 6)", ctl_buf->buflen);
		return;
	}

	fd = buf_to_uint32(&ctl_buf->buf[1]);
	op_strlcpy(reason, &ctl_buf->buf[5], sizeof(reason));
	client_p = find_cli_connid_hash(fd);
	if(client_p == NULL || client_p->localClient == NULL)
		return;

	if(IsAnyServer(client_p))
	{
		int scope = (is_remote_connect(client_p) && !IsServer(client_p))
			? L_NETWIDE : L_ALL;
		sendto_realops_snomask(SNO_GENERAL, scope,
			"ssld error for %s: %s", client_p->name, reason);
		ilog(L_SERVER, "ssld error for %s: %s",
			log_client_name(client_p, SHOW_IP), reason);
	}
	ilog(L_SSL, "TLS error for %s: %s", log_client_name(client_p, SHOW_IP), reason);

	/* If a TLS open callback is still pending, deliver the error now. */
	if(client_p->localClient->ssl_callback)
	{
		SSL_OPEN_CB *hdl = client_p->localClient->ssl_callback;

		client_p->localClient->ssl_callback = NULL;

		if (hdl(client_p, OP_ERROR_SSL))
		{
			/* the callback has exited the client */
			return;
		}
	}

	if(IsAnyServer(client_p) || IsRegistered(client_p))
	{
		/* Drain any final ERROR/QUIT the peer may have sent. */
		if (!strcmp(reason, "Remote host closed the connection"))
			read_packet(client_p->localClient->F, client_p);
		if (IsAnyDead(client_p))
			return;
	}
	exit_client(client_p, client_p, &me, reason);
}


static void
ssl_process_cipher_string(ssl_ctl_t *ctl, ssl_ctl_buf_t *ctl_buf)
{
	struct Client *client_p;
	const char *cstring;
	uint32_t fd;

	if(ctl_buf->buflen < 6)
	{
		ilog(L_SSL, "ssl_process_cipher_string: short message (len=%zu, need 6)", ctl_buf->buflen);
		return;
	}

	fd = buf_to_uint32(&ctl_buf->buf[1]);
	cstring = (const char *)&ctl_buf->buf[5];

	if(EmptyString(cstring))
		return;

	client_p = find_cli_connid_hash(fd);
	if(client_p != NULL && client_p->localClient != NULL)
	{
		op_free(client_p->localClient->cipher_string);
		client_p->localClient->cipher_string = op_strdup(cstring);
		ilog(L_SSL, "TLS cipher for %s: %s", log_client_name(client_p, SHOW_IP), cstring);
	}
}


static void
ssl_process_certfp(ssl_ctl_t * ctl, ssl_ctl_buf_t * ctl_buf)
{
	struct Client *client_p;
	uint32_t fd;
	uint32_t certfp_method;
	uint32_t len;
	uint8_t *certfp;
	char *certfp_string;
	const char *method_string;
	int method_len;

	if(ctl_buf->buflen > OP_SSL_CERTFP_HDR_LEN + OP_SSL_CERTFP_LEN)
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"SSL certfp message too large (%zu bytes), dropping", ctl_buf->buflen);
		return;
	}

	fd = buf_to_uint32(&ctl_buf->buf[1]);
	certfp_method = buf_to_uint32(&ctl_buf->buf[5]);
	len = buf_to_uint32(&ctl_buf->buf[9]);

	/* Validate the embedded length against the actual message size so
	 * that a malicious/buggy ssld cannot cause len*2 to wrap and produce
	 * an undersized allocation followed by a heap write past the buffer.
	 * The lower-bound check is required to avoid size_t underflow in the
	 * subtraction (the upper-bound guard above only rejects oversized
	 * messages).  Also reject len==0: a zero-length fingerprint is a
	 * protocol violation and would produce an empty certfp string. */
	if(ctl_buf->buflen < OP_SSL_CERTFP_HDR_LEN ||
	   len == 0 || len != ctl_buf->buflen - OP_SSL_CERTFP_HDR_LEN)
	{
		ilog(L_SSL, "ssl_process_certfp: malformed message (buflen=%zu, len=%u)",
		     ctl_buf->buflen, (unsigned)len);
		return;
	}

	certfp = (uint8_t *)&ctl_buf->buf[OP_SSL_CERTFP_HDR_LEN];
	client_p = find_cli_connid_hash(fd);
	if(client_p == NULL)
		return;

	switch (certfp_method) {
	case OP_SSL_CERTFP_METH_CERT_SHA1:
		method_string = CERTFP_PREFIX_CERT_SHA1;
		break;
	case OP_SSL_CERTFP_METH_CERT_SHA256:
		method_string = CERTFP_PREFIX_CERT_SHA256;
		break;
	case OP_SSL_CERTFP_METH_CERT_SHA512:
		method_string = CERTFP_PREFIX_CERT_SHA512;
		break;
	case OP_SSL_CERTFP_METH_SPKI_SHA256:
		method_string = CERTFP_PREFIX_SPKI_SHA256;
		break;
	case OP_SSL_CERTFP_METH_SPKI_SHA512:
		method_string = CERTFP_PREFIX_SPKI_SHA512;
		break;
	default:
		return;
	}
	method_len = strlen(method_string);

	certfp_string = op_malloc(method_len + len * 2 + 1);
	op_strlcpy(certfp_string, method_string, method_len + len * 2 + 1);
	for(uint32_t i = 0; i < len; i++)
		snprintf(certfp_string + method_len + 2 * i, 3, "%02x",
				certfp[i]);

	ilog(L_SSL, "TLS certfp for %s: %s", log_client_name(client_p, SHOW_IP), certfp_string);

	/*
	 * Store the fingerprint in the per-method slot on LocalUser so that
	 * any method can be retrieved later (WHOIS, oper auth, etc.).
	 * For remote clients localClient is NULL; they only get client->certfp.
	 */
	int idx = certfp_method_to_idx((int)certfp_method);
	if (idx >= 0 && client_p->localClient != NULL)
	{
		op_free(client_p->localClient->certfps[idx]);
		client_p->localClient->certfps[idx] = certfp_string;
		certfp_string = NULL;  /* ownership transferred */
	}

	/*
	 * Keep client->certfp pointing to the server-configured auth method
	 * fingerprint.  This is used for S2S propagation (ENCAP CERTFP) and
	 * any code path that cannot reach localClient (remote clients).
	 */
	if ((int)certfp_method == ConfigFileEntry.certfp_method)
	{
		op_free(client_p->certfp);
		if (certfp_string != NULL)
		{
			/* Remote client: take ownership directly. */
			client_p->certfp = certfp_string;
			certfp_string = NULL;
		}
		else
		{
			/* Local client: duplicate from the certfps[] slot. */
			client_p->certfp = op_strdup(client_p->localClient->certfps[idx]);
		}
	}

	op_free(certfp_string);  /* NULL-safe; non-NULL only for non-auth methods on remote clients */
}

static void
ssl_process_cmd_recv(ssl_ctl_t * ctl)
{
	static const char *cannot_setup_ssl = "ssld cannot setup ssl, check your certificates and private key";
	static const char *no_ssl_or_zlib = "ssld has neither SSL/TLS or zlib support killing all sslds";
	op_dlink_node *ptr, *next;
	ssl_ctl_buf_t *ctl_buf;
	unsigned long len;

	if(ctl->dead)
		return;

	OP_DLINK_FOREACH_SAFE(ptr, next, ctl->readq.head)
	{
		ctl_buf = ptr->data;
		if(ctl_buf->buflen < 1)
		{
			ilog(L_MAIN, "ssl_process_cmd_recv: zero-length message from ssld, ignoring");
			op_dlinkDelete(ptr, &ctl->readq);
			op_free(ctl_buf->buf);
			op_free(ctl_buf);
			continue;
		}

		switch (*ctl_buf->buf)
		{
		case 'N':
			ircd_ssl_ok = false;	/* ssld says it can't do ssl/tls */
			break;
		case 'O':
			ssl_process_open_fd(ctl, ctl_buf);
			break;
		case 'D':
			ssl_process_dead_fd(ctl, ctl_buf);
			break;
		case 'C':
			ssl_process_cipher_string(ctl, ctl_buf);
			break;
		case 'F':
			ssl_process_certfp(ctl, ctl_buf);
			break;
		case 'I':
			ircd_ssl_ok = false;
			ilog(L_MAIN, "%s", cannot_setup_ssl);
			sendto_realops_snomask(SNO_GENERAL, L_ALL, "%s", cannot_setup_ssl);
			break;
		case 'U':
			ircd_zlib_ok = 0;
			ircd_ssl_ok = false;
			ilog(L_MAIN, "%s", no_ssl_or_zlib);
			sendto_realops_snomask(SNO_GENERAL, L_ALL, "%s", no_ssl_or_zlib);
			ssl_killall();
			return;
		case 'V':
			len = ctl_buf->buflen - 1;
			if (len > sizeof(ctl->version) - 1)
				len = sizeof(ctl->version) - 1;
			memcpy(ctl->version, &ctl_buf->buf[1], len);
			ctl->version[len] = '\0';
			__attribute__((fallthrough));
		case 'z':
			ircd_zlib_ok = 0;
			break;
		default:
			/* Log only the command byte, not the raw buffer, to avoid
			 * treating an untrusted IPC payload as a C string. */
			ilog(L_MAIN, "Received invalid command from ssld: 0x%02x",
			     (unsigned char)*ctl_buf->buf);
			sendto_realops_snomask(SNO_GENERAL, L_ALL, "Received invalid command from ssld");
			break;
		}
		op_dlinkDelete(ptr, &ctl->readq);
		op_free(ctl_buf->buf);
		op_free(ctl_buf);
	}

}


static void
ssl_read_ctl(op_fde_t * F, void *data)
{
	ssl_ctl_buf_t *ctl_buf;
	ssl_ctl_t *ctl = data;
	int retlen;

	if(ctl->dead)
		return;
	do
	{
		ctl_buf = op_malloc(sizeof(ssl_ctl_buf_t));
		ctl_buf->buf = op_malloc(READSIZE);
		retlen = op_recv_fd_buf(ctl->F, ctl_buf->buf, READSIZE, ctl_buf->F, 4);
		ctl_buf->buflen = retlen;
		if(retlen <= 0)
		{
			op_free(ctl_buf->buf);
			op_free(ctl_buf);
		}
		else
			op_dlinkAddTail(ctl_buf, &ctl_buf->node, &ctl->readq);
	}
	while(retlen > 0);

	if(retlen == 0 || (retlen < 0 && !op_ignore_errno(errno)))
	{
		ssl_dead(ctl);
		return;
	}
	ssl_process_cmd_recv(ctl);
	op_setselect(ctl->F, OP_SELECT_READ, ssl_read_ctl, ctl);
}

static ssl_ctl_t *
which_ssld(void)
{
	ssl_ctl_t *ctl, *lowest = NULL;
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, ssl_daemons.head)
	{
		ctl = ptr->data;
		if(ctl->dead)
			continue;
		if(ctl->shutdown)
			continue;
		if(lowest == NULL)
		{
			lowest = ctl;
			continue;
		}
		if(ctl->cli_count < lowest->cli_count)
			lowest = ctl;
	}
	return lowest;
}

static void
ssl_write_ctl(op_fde_t * F, void *data)
{
	ssl_ctl_t *ctl = data;
	ssl_ctl_buf_t *ctl_buf;
	op_dlink_node *ptr, *next;
	int retlen, x;

	if(ctl->dead)
		return;

	OP_DLINK_FOREACH_SAFE(ptr, next, ctl->writeq.head)
	{
		ctl_buf = ptr->data;
		retlen = op_send_fd_buf(ctl->F, ctl_buf->F, ctl_buf->nfds, ctl_buf->buf, ctl_buf->buflen, ctl->pid);
		if(retlen > 0)
		{
			op_dlinkDelete(ptr, &ctl->writeq);
			for(x = 0; x < ctl_buf->nfds; x++)
				op_close(ctl_buf->F[x]);
			op_free(ctl_buf->buf);
			op_free(ctl_buf);

		}
		if(retlen == 0 || (retlen < 0 && !op_ignore_errno(errno)))
		{
			ssl_dead(ctl);
			return;
		}
		else
		{
			op_setselect(ctl->F, OP_SELECT_WRITE, ssl_write_ctl, ctl);
		}
	}
}

static void
ssl_cmd_write_queue(ssl_ctl_t * ctl, op_fde_t ** F, int count, const void *buf, size_t buflen)
{
	ssl_ctl_buf_t *ctl_buf;
	int x;

	if(ctl->dead)
		return;

	ctl_buf = op_malloc(sizeof(ssl_ctl_buf_t));
	ctl_buf->buf = op_malloc(buflen);
	memcpy(ctl_buf->buf, buf, buflen);
	ctl_buf->buflen = buflen;

	for(x = 0; x < count && x < MAXPASSFD; x++)
	{
		ctl_buf->F[x] = F[x];
	}
	ctl_buf->nfds = count;
	op_dlinkAddTail(ctl_buf, &ctl_buf->node, &ctl->writeq);
	ssl_write_ctl(ctl->F, ctl);
}


static void
send_new_ssl_certs_one(ssl_ctl_t * ctl)
{
	if(!ServerInfo.ssl_cert)
		return;

	const char *cert       = ServerInfo.ssl_cert;
	const char *key        = ServerInfo.ssl_private_key ? ServerInfo.ssl_private_key : "";
	const char *dhparam    = ServerInfo.ssl_dh_params    ? ServerInfo.ssl_dh_params    : "";
	const char *cipherlist = ServerInfo.ssl_cipher_list  ? ServerInfo.ssl_cipher_list  : "";

	/* 'K' + reserved_nul + cert\0 + key\0 + dhparam\0 + cipherlist\0 + verify_char */
	size_t len = 2
	           + strlen(cert)       + 1
	           + strlen(key)        + 1
	           + strlen(dhparam)    + 1
	           + strlen(cipherlist) + 1
	           + 1; /* verify byte */

	if(len > sizeof(tmpbuf))
	{
		sendto_realops_snomask(SNO_GENERAL, L_ALL,
				       "Parameters for send_new_ssl_certs_one too long (%zu > %zu) to pass to ssld, not sending...",
				       len, sizeof(tmpbuf));
		ilog(L_MAIN,
		     "Parameters for send_new_ssl_certs_one too long (%zu > %zu) to pass to ssld, not sending...",
		     len, sizeof(tmpbuf));
		return;
	}

	/* Build by hand — snprintf stops at the first embedded NUL in the format. */
	char *p = tmpbuf;
	size_t off = 0;
	*p++ = 'K'; off++;
	*p++ = '\0'; off++;  /* reserved byte */
#define APPEND_STR(s) do { size_t n = strlen(s)+1; memcpy(p,s,n); p+=n; off+=n; } while(0)
	APPEND_STR(cert);
	APPEND_STR(key);
	APPEND_STR(dhparam);
	APPEND_STR(cipherlist);
#undef APPEND_STR
	*p++ = ServerInfo.ssl_client_cert ? '1' : '0'; off++;

	ssl_cmd_write_queue(ctl, NULL, 0, tmpbuf, off);
	ilog(L_SSL, "TLS certs sent to ssld: cert=%s key=%s verify=%s",
	     cert, key, ServerInfo.ssl_client_cert ? "yes" : "no");
}

static void
send_certfp_method(ssl_ctl_t *ctl)
{
	char buf[5];

	buf[0] = 'F';
	uint32_to_buf(&buf[1], ConfigFileEntry.certfp_method);
	ssl_cmd_write_queue(ctl, NULL, 0, buf, sizeof(buf));
}

static void
send_listener_sni_certs_one(ssl_ctl_t *ctl)
{
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, listener_list.head)
	{
		struct Listener *listener = ptr->data;

		if(listener->ssl_sni_name == NULL || listener->ssl_cert == NULL)
			continue;

		const char *cert       = listener->ssl_cert;
		const char *key        = listener->ssl_key ? listener->ssl_key : cert;
		const char *dhparam    = ServerInfo.ssl_dh_params    ? ServerInfo.ssl_dh_params    : "";
		const char *cipherlist = ServerInfo.ssl_cipher_list  ? ServerInfo.ssl_cipher_list  : "";
		const char *hostname   = listener->ssl_sni_name;

		size_t len = 2                   /* 'K' + reserved nul */
		           + strlen(cert)    + 1
		           + strlen(key)     + 1
		           + strlen(dhparam) + 1
		           + strlen(cipherlist) + 1
		           + 1                   /* verify byte */
		           + strlen(hostname) + 1;

		if(len > sizeof(tmpbuf))
		{
			sendto_realops_snomask(SNO_GENERAL, L_ALL,
			    "SNI cert parameters for %s too long (%zu bytes), skipping",
			    hostname, len);
			continue;
		}

		/* snprintf cannot handle embedded NULs — build the message by hand. */
		char *p = tmpbuf;
		size_t off = 0;
		*p++ = 'K'; off++;
		*p++ = '\0'; off++;  /* reserved byte */
#define APPEND_STR(s) do { size_t n = strlen(s)+1; memcpy(p,s,n); p+=n; off+=n; } while(0)
		APPEND_STR(cert);
		APPEND_STR(key);
		APPEND_STR(dhparam);
		APPEND_STR(cipherlist);
		*p++ = ServerInfo.ssl_client_cert ? '1' : '0'; off++;
		APPEND_STR(hostname);
#undef APPEND_STR

		ssl_cmd_write_queue(ctl, NULL, 0, tmpbuf, off);
	}
}

static void
ssld_update_config_one(ssl_ctl_t *ctl)
{
	send_certfp_method(ctl);
	send_new_ssl_certs_one(ctl);
	send_listener_sni_certs_one(ctl);
}

void
ssld_update_config(void)
{
	op_dlink_node *ptr;

	OP_DLINK_FOREACH(ptr, ssl_daemons.head)
	{
		ssl_ctl_t *ctl = ptr->data;

		if (ctl->dead || ctl->shutdown)
			continue;

		ssld_update_config_one(ctl);
	}
}

ssl_ctl_t *
start_ssld_accept(op_fde_t * sslF, op_fde_t * plainF, uint32_t id)
{
	op_fde_t *F[2];
	ssl_ctl_t *ctl;
	char buf[5];
	F[0] = sslF;
	F[1] = plainF;

	buf[0] = 'A';
	uint32_to_buf(&buf[1], id);
	ctl = which_ssld();
	if(!ctl)
		return NULL;
	ctl->cli_count++;
	ssl_cmd_write_queue(ctl, F, 2, buf, sizeof(buf));
	return ctl;
}

ssl_ctl_t *
start_ssld_connect(op_fde_t * sslF, op_fde_t * plainF, uint32_t id)
{
	op_fde_t *F[2];
	ssl_ctl_t *ctl;
	char buf[5];
	F[0] = sslF;
	F[1] = plainF;

	buf[0] = 'C';
	uint32_to_buf(&buf[1], id);

	ctl = which_ssld();
	if(!ctl)
		return NULL;
	ctl->cli_count++;
	ssl_cmd_write_queue(ctl, F, 2, buf, sizeof(buf));
	return ctl;
}

void
ssld_decrement_clicount(ssl_ctl_t * ctl)
{
	if(ctl == NULL)
		return;

	ctl->cli_count--;
	if(ctl->shutdown && !ctl->cli_count)
	{
		ctl->dead = 1;
		op_kill(ctl->pid, SIGKILL);
	}
	if(ctl->dead && !ctl->cli_count)
	{
		free_ssl_daemon(ctl);
	}
}

static void
cleanup_dead_ssl(void *unused)
{
	op_dlink_node *ptr, *next;
	ssl_ctl_t *ctl;
	OP_DLINK_FOREACH_SAFE(ptr, next, ssl_daemons.head)
	{
		ctl = ptr->data;
		if(ctl->dead && !ctl->cli_count)
		{
			free_ssl_daemon(ctl);
		}
	}
}

int
get_ssld_count(void)
{
	return ssld_count;
}

void
ssld_foreach_info(void (*func)(void *data, pid_t pid, int cli_count,
                               enum ssld_status status, const char *version),
                  void *data)
{
	op_dlink_node *ptr, *next;
	ssl_ctl_t *ctl;
	OP_DLINK_FOREACH_SAFE(ptr, next, ssl_daemons.head)
	{
		ctl = ptr->data;
		func(data, ctl->pid, ctl->cli_count,
			ctl->dead ? SSLD_DEAD :
				(ctl->shutdown ? SSLD_SHUTDOWN : SSLD_ACTIVE),
			ctl->version);
	}
}

void
init_ssld(void)
{
	op_event_addish("cleanup_dead_ssld", cleanup_dead_ssl, NULL, 60);
}
