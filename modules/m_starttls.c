/*
 * Copyright (c) 2012 William Pitcock <nenolod@dereferenced.org>.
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
#include "client.h"
#include "match.h"
#include "hash.h"
#include "ircd.h"
#include "numeric.h"
#include "send.h"
#include "msg.h"
#include "modules.h"
#include "sslproc.h"
#include "s_assert.h"
#include "s_serv.h"
#include "logger.h"

static const char starttls_desc[] = "Provides the tls CAP and STARTTLS command";

static void mr_starttls(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message starttls_msgtab = {
	"STARTTLS", 0, 0, 0, 0,
	{ {mr_starttls, 0}, mg_ignore, mg_ignore, mg_ignore, mg_ignore, mg_ignore }
};

mapi_clist_av1 starttls_clist[] = { &starttls_msgtab, NULL };

unsigned int CLICAP_TLS = 0;

/*
 * tls_visible - report whether the "tls" capability should be advertised.
 *
 * The capability is only offered when at least one ssld worker is available
 * and the global SSL flag is set.
 */
static bool
tls_visible(struct Client *ignored)
{
	return ircd_ssl_ok && get_ssld_count();
}

static struct ClientCapability capdata_tls = {
	.visible = tls_visible,
};

mapi_cap_list_av2 starttls_cap_list[] = {
	{ MAPI_CAP_CLIENT, "tls", &capdata_tls, &CLICAP_TLS },
	{ 0, NULL, NULL, NULL }
};

DECLARE_MODULE_AV2(starttls, NULL, NULL, starttls_clist, NULL, NULL, starttls_cap_list, NULL, starttls_desc);

/*
 * mr_starttls - handle the STARTTLS command from a pre-registration client.
 *
 * Validates preconditions (local connection, not already TLS, ssld available),
 * creates a Unix-domain socket pair for the ssld offload process, flushes any
 * buffered plaintext, sends RPL_STARTTLS, then hands the connection off to
 * ssld.  On failure after the reply has been sent the client is disconnected
 * because it is now waiting for a TLS handshake that will not arrive.
 */
static void
mr_starttls(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
            int parc, const char *parv[])
{
	if (!MyConnect(client_p))
		return;

	if (IsSSL(client_p)) {
		sendto_one_numeric(client_p, ERR_STARTTLS,
		                   form_str(ERR_STARTTLS),
		                   "Nested TLS handshake not allowed");
		return;
	}

	if (!ircd_ssl_ok || !get_ssld_count()) {
		sendto_one_numeric(client_p, ERR_STARTTLS,
		                   form_str(ERR_STARTTLS),
		                   "TLS is not configured");
		return;
	}

	op_fde_t *F[2];
	if (op_socketpair(AF_UNIX, SOCK_STREAM, 0, &F[0], &F[1],
	                  "STARTTLS ssld session") == -1) {
		ilog_error("error creating SSL/TLS socketpair for ssld slave");
		sendto_one_numeric(client_p, ERR_STARTTLS,
		                   form_str(ERR_STARTTLS),
		                   "Unable to create SSL/TLS socketpair for ssld offload slave");
		return;
	}

	s_assert(client_p->localClient != NULL);

	/* Discard any residual plaintext data from the receive queue. */
	op_linebuf_donebuf(&client_p->localClient->buf_recvq);

	sendto_one_numeric(client_p, RPL_STARTTLS, form_str(RPL_STARTTLS));
	send_queued(client_p);

	ssl_ctl_t *ctl = start_ssld_accept(client_p->localClient->F, F[1],
	                                   connid_get(client_p));
	if (ctl == NULL) {
		/*
		 * ssld disappeared between the availability check and here.
		 * Both ends of the socketpair were created but never transferred,
		 * so close them explicitly.  The client already received
		 * RPL_STARTTLS and is expecting a handshake; drop the connection.
		 */
		op_close(F[0]);
		op_close(F[1]);
		exit_client(client_p, client_p, &me, "STARTTLS offload failed");
		return;
	}

	client_p->localClient->F       = F[0];
	client_p->localClient->ssl_ctl = ctl;
	SetSSL(client_p);
}
