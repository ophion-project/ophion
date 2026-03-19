/*
 * Copyright (c) 2019 Aaron M.D. Jones
 * Copyright (c) 2021 Ariadne Conill
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * This software is provided 'as is' and without any warranty, express or
 * implied.  In no event shall the authors be liable for any damages arising
 * from the use of this software.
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
		op_strlcpy(user_p->suser, sess->authzid, sizeof user_p->suser);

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
	(void)msgbuf_p;
	(void)client_p;
	(void)parc;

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
	struct sasl_output_buf outbuf = { .buf = NULL, .len = 0 };
	enum sasl_mechanism_result ret;

	if (!sess->continuing) {
		ret = sess->mech->start_fn(sess, &outbuf);
	} else {
		int declen = 0;
		unsigned char *decbuf = op_base64_decode(
		        (const unsigned char *)parv[1], strlen(parv[1]), &declen);

		/* Guard against a failed decode: declen may be -1 when the
		 * base64 input is malformed.  Passing (size_t)(-1) = SIZE_MAX
		 * as the buffer length to the mechanism's step_fn would cause
		 * memchr() and memcpy() to read/write far beyond the heap
		 * allocation, causing a heap overread or crash. */
		if (decbuf == NULL || declen < 0) {
			op_free(decbuf);
			end_session(source_p);
			sendto_one(source_p, form_str(ERR_SASLFAIL),
			           me.name,
			           EmptyString(source_p->name) ? "*" : source_p->name);
			return;
		}

		const struct sasl_input_buf inbuf = {
			.buf = decbuf,
			.len = (size_t)declen,
		};

		ret = sess->mech->step_fn(sess, &inbuf, &outbuf);
		op_free(decbuf);
	}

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

		if (outbuf.buf != NULL && outbuf.len > 0) {
			/* Send the response in SASL_MAXPACKET_B64-byte chunks. */
			unsigned char *encbuf    = op_base64_encode(outbuf.buf, outbuf.len);
			unsigned char *encbufptr = encbuf;
			size_t         enclen    = strlen((char *)encbuf);
			size_t         encbuflast = SASL_MAXPACKET_B64;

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

			op_free(encbuf);

			/* A trailing '+' signals an empty final fragment. */
			if (encbuflast == SASL_MAXPACKET_B64)
				sendto_one(source_p, "AUTHENTICATE +");
		} else {
			/* No server data to send; '+' signals an empty challenge. */
			sendto_one(source_p, "AUTHENTICATE +");
		}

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
