/*
 * ophion: an advanced internet relay chat daemon.
 * m_sasl_core.c: SASL authentication support (AUTHENTICATE command).
 *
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301
 * USA
 */

#include "stdinc.h"
#include "client.h"
#include "sasl.h"
#include "hash.h"
#include "send.h"
#include "msg.h"
#include "modules.h"
#include "numeric.h"
#include "reject.h"
#include "s_serv.h"
#include "s_stats.h"
#include "string.h"
#include "s_newconf.h"
#include "s_conf.h"

#ifndef MINIMUM
#  define MINIMUM(a, b) (((a) < (b)) ? (a) : (b))
#endif

static const char sasl_desc[] = "Provides SASL authentication support";

static void m_authenticate(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message authenticate_msgtab = {
	"AUTHENTICATE", 0, 0, 0, 0,
	{ {m_authenticate, 2}, {m_authenticate, 2}, mg_ignore, mg_ignore, mg_ignore, {m_authenticate, 2} }
};

mapi_clist_av1 sasl_clist[] = { &authenticate_msgtab, NULL };

static struct ClientCapability capdata_sasl = {
	.flags = CLICAP_FLAGS_STICKY,
};

static unsigned int CLICAP_SASL = 0;

mapi_cap_list_av2 sasl_cap_list[] = {
	{ MAPI_CAP_CLIENT, "sasl", &capdata_sasl, &CLICAP_SASL },
	{ 0, NULL, NULL, NULL },
};

static int h_sasl_start;

mapi_hlist_av1 sasl_hlist[] = {
	{ "sasl_start", &h_sasl_start },
	{ NULL, NULL }
};

DECLARE_MODULE_AV2(sasl_core, NULL, NULL, sasl_clist, sasl_hlist, NULL, sasl_cap_list, NULL, sasl_desc);

/* --- helpers ------------------------------------------------------------ */

/*
 * end_session - release the SASL session state for a local client.
 */
static void
end_session(struct Client *client_p)
{
	if (!MyClient(client_p))
		return;

	op_free(client_p->localClient->sess);
	client_p->localClient->sess = NULL;
}

/*
 * login_session - mark the client as authenticated and clean up session state.
 *
 * If the session carried an authorisation identity (authzid), copy it into
 * the user's suser field so the rest of the server can see who logged in.
 */
static void
login_session(struct Client *client_p)
{
	if (!MyClient(client_p))
		return;

	struct User *user_p = client_p->user;
	if (!IsPerson(client_p) && IsUnknown(client_p))
		user_p = make_user(client_p);

	struct sasl_session *sess = client_p->localClient->sess;
	if (sess != NULL && *sess->authzid)
		op_strlcpy(user_p->suser, sess->authzid, sizeof sess->authzid);

	end_session(client_p);
}

/* --- command handler ---------------------------------------------------- */

/*
 * m_authenticate - handle the AUTHENTICATE command.
 *
 * On the first message the mechanism name is given; subsequent messages carry
 * base64-encoded challenge responses.  The handler drives a sasl_mechanism
 * state machine and sends back AUTHENTICATE continuations or terminal
 * numerics as appropriate.
 */
static void
m_authenticate(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
               int parc, const char *parv[])
{
	if (!IsCapable(source_p, CLICAP_SASL))
		return;

	/* Reject malformed tokens before doing anything else. */
	if (*parv[1] == ':' || strchr(parv[1], ' ')) {
		exit_client(client_p, client_p, client_p, "Malformed AUTHENTICATE");
		return;
	}

	if (strlen(parv[1]) > 400) {
		sendto_one(source_p, form_str(ERR_SASLTOOLONG),
		           me.name,
		           EmptyString(source_p->name) ? "*" : source_p->name);
		return;
	}

	/* First message: start a new session via the sasl_start hook. */
	if (source_p->localClient->sess == NULL) {
		struct sasl_hook_data hdata = {
			.client = source_p,
			.name   = parv[1],
		};

		call_hook(h_sasl_start, &hdata);

		if (hdata.mech == NULL) {
			sendto_one(source_p, form_str(ERR_SASLFAIL),
			           me.name,
			           EmptyString(source_p->name) ? "*" : source_p->name);
			return;
		}

		source_p->localClient->sess = op_malloc(sizeof(struct sasl_session));
		source_p->localClient->sess->mech   = hdata.mech;
		source_p->localClient->sess->client = source_p;
	}

	struct sasl_session *sess = source_p->localClient->sess;

	if (sess->mech == NULL) {
		end_session(source_p);
		sendto_one(source_p, form_str(ERR_SASLFAIL),
		           me.name,
		           EmptyString(source_p->name) ? "*" : source_p->name);
		return;
	}

	/* Drive the mechanism one step forward. */
	struct sasl_output_buf outbuf;
	enum sasl_mechanism_result ret;

	if (!sess->continuing) {
		ret = sess->mech->start_fn(sess, &outbuf);
	} else {
		int declen;
		unsigned char *decbuf = op_base64_decode(
		        (const unsigned char *)parv[1], strlen(parv[1]), &declen);

		const struct sasl_input_buf inbuf = {
			.buf = decbuf,
			.len = declen,
		};

		ret = sess->mech->step_fn(sess, &inbuf, &outbuf);
		op_free(decbuf);
	}

	unsigned char *encbuf    = op_base64_encode(outbuf.buf, outbuf.len);
	unsigned char *encbufptr = encbuf;
	size_t         enclen    = strlen((char *)encbuf);
	size_t         encbuflast = SASL_MAXPACKET_B64;

	switch (ret) {
	case SASL_MRESULT_ERROR:
	case SASL_MRESULT_FAILURE:
		end_session(source_p);
		sendto_one(source_p, form_str(ERR_SASLFAIL),
		           me.name,
		           EmptyString(source_p->name) ? "*" : source_p->name);
		return;

	case SASL_MRESULT_CONTINUE:
		sess->continuing = true;

		/* Send the response in SASL_MAXPACKET_B64-byte chunks. */
		for (size_t rem = enclen; rem != 0; ) {
			unsigned char part[SASL_MAXPACKET_B64];
			size_t chunk = MINIMUM(SASL_MAXPACKET_B64, rem);

			memset(part, 0x00, sizeof part);
			memcpy(part, encbufptr, chunk);

			sendto_one(source_p, "AUTHENTICATE %s", part);

			encbufptr  += chunk;
			rem        -= chunk;
			encbuflast  = chunk;
		}

		/* A trailing '+' signals an empty final fragment. */
		if (encbuflast == SASL_MAXPACKET_B64)
			sendto_one(source_p, "AUTHENTICATE +");

		break;

	case SASL_MRESULT_SUCCESS:
		login_session(source_p);

		if (*source_p->user->suser)
			sendto_one(source_p, form_str(RPL_LOGGEDIN),
			           me.name,
			           EmptyString(source_p->name)     ? "*" : source_p->name,
			           EmptyString(source_p->name)     ? "*" : source_p->name,
			           EmptyString(source_p->username) ? "*" : source_p->username,
			           EmptyString(source_p->host)     ? "*" : source_p->host,
			           source_p->user->suser, source_p->user->suser);

		sendto_one(source_p, form_str(RPL_SASLSUCCESS),
		           me.name,
		           EmptyString(source_p->name) ? "*" : source_p->name);
		break;
	}
}
