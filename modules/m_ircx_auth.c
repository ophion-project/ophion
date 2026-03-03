/*
 * ophion: an advanced internet relay chat daemon.
 * m_ircx_auth.c: IRCX AUTH command mapped to SASL authentication.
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

/*
 * IRCX AUTH command
 *
 * AUTH <mechanism> <sequence> [:<data>]
 *
 * Provides IRCX-style authentication that drives the underlying SASL
 * mechanism infrastructure.
 *
 * <sequence> values:
 *   I  - Initial auth request (includes payload)
 *   S  - Subsequent auth step (continuation)
 *   *  - Abort current auth
 */

#include "stdinc.h"
#include "client.h"
#include "sasl.h"
#include "hash.h"
#include "send.h"
#include "msg.h"
#include "modules.h"
#include "numeric.h"
#include "s_serv.h"
#include "s_conf.h"
#include "hook.h"

static const char ircx_auth_desc[] =
	"Provides IRCX AUTH command mapped to SASL authentication";

static void m_auth(struct MsgBuf *msgbuf_p, struct Client *client_p,
		   struct Client *source_p, int parc, const char *parv[]);

struct Message auth_msgtab = {
	"AUTH", 0, 0, 0, 0,
	{{m_auth, 3}, {m_auth, 3}, mg_ignore, mg_ignore, mg_ignore, {m_auth, 3}}
};

mapi_clist_av1 ircx_auth_clist[] = { &auth_msgtab, NULL };

DECLARE_MODULE_AV2(ircx_auth, NULL, NULL, ircx_auth_clist, NULL, NULL, NULL, NULL, ircx_auth_desc);

static void
end_auth_session(struct Client *client_p)
{
	if (!MyClient(client_p))
		return;

	if (client_p->localClient->sess != NULL)
	{
		if (client_p->localClient->sess->mech != NULL &&
		    client_p->localClient->sess->mech->finish_fn != NULL)
			client_p->localClient->sess->mech->finish_fn(client_p->localClient->sess);

		op_free(client_p->localClient->sess);
		client_p->localClient->sess = NULL;
	}
}

static void
login_auth_session(struct Client *client_p)
{
	/* Allow unknown (pre-registration) clients — MyClient requires STAT_CLIENT */
	if (!MyConnect(client_p))
		return;

	struct User *user_p = client_p->user;
	if (user_p == NULL)
		user_p = make_user(client_p);

	struct sasl_session *sess = client_p->localClient->sess;
	if (sess != NULL && *sess->authzid)
		op_strlcpy(user_p->suser, sess->authzid, sizeof user_p->suser);

	end_auth_session(client_p);
}

static void
m_auth(struct MsgBuf *msgbuf_p, struct Client *client_p,
       struct Client *source_p, int parc, const char *parv[])
{
	const char *mechanism = parv[1];
	const char *sequence  = parv[2];
	const char *data      = (parc > 3) ? parv[3] : NULL;
	const char *nick      = EmptyString(source_p->name) ? "*" : source_p->name;

	/* AUTH * - abort */
	if (!strcmp(mechanism, "*"))
	{
		end_auth_session(source_p);
		sendto_one(source_p, form_str(ERR_SASLABORTED), me.name, nick);
		return;
	}

	/* Sequence must be I (initial) or S (step) */
	if (irccmp(sequence, "I") != 0 && irccmp(sequence, "S") != 0)
	{
		sendto_one(source_p, form_str(ERR_SASLFAIL), me.name, nick);
		return;
	}

	/* Initial request */
	if (irccmp(sequence, "I") == 0)
	{
		/* abort any existing session */
		end_auth_session(source_p);

		/* ask for the mechanism via sasl_start hook */
		struct sasl_hook_data hdata = {
			.client = source_p,
			.name   = mechanism,
		};

		call_hook(register_hook("sasl_start"), &hdata);

		if (hdata.mech == NULL)
		{
			sendto_one(source_p, form_str(ERR_SASLFAIL), me.name, nick);
			return;
		}

		source_p->localClient->sess = op_malloc(sizeof(struct sasl_session));
		memset(source_p->localClient->sess, 0, sizeof(struct sasl_session));
		source_p->localClient->sess->mech   = hdata.mech;
		source_p->localClient->sess->client = source_p;

		/* run the start function */
		struct sasl_output_buf start_out = { 0 };
		enum sasl_mechanism_result start_ret =
			source_p->localClient->sess->mech->start_fn(source_p->localClient->sess, &start_out);

		op_free(start_out.buf);

		if (start_ret == SASL_MRESULT_ERROR || start_ret == SASL_MRESULT_FAILURE)
		{
			end_auth_session(source_p);
			sendto_one(source_p, form_str(ERR_SASLFAIL), me.name, nick);
			return;
		}

		/* if we have data, feed it to step_fn right away */
		if (data != NULL && *data != '\0')
		{
			int dec_len;
			unsigned char *dec_buf = op_base64_decode(
				(const unsigned char *)data, strlen(data), &dec_len);

			const struct sasl_input_buf step_in = {
				.buf = dec_buf,
				.len = dec_len,
			};

			struct sasl_output_buf step_out = { 0 };
			enum sasl_mechanism_result step_ret =
				source_p->localClient->sess->mech->step_fn(
					source_p->localClient->sess, &step_in, &step_out);

			op_free(dec_buf);
			op_free(step_out.buf);

			switch (step_ret)
			{
			case SASL_MRESULT_SUCCESS:
				login_auth_session(source_p);

				if (source_p->user != NULL && *source_p->user->suser)
					sendto_one(source_p, form_str(RPL_LOGGEDIN),
						   me.name, nick,
						   nick,
						   EmptyString(source_p->username) ? "*" : source_p->username,
						   EmptyString(source_p->host) ? "*" : source_p->host,
						   source_p->user->suser, source_p->user->suser);

				sendto_one(source_p, form_str(RPL_SASLSUCCESS), me.name, nick);
				return;

			case SASL_MRESULT_CONTINUE:
				source_p->localClient->sess->continuing = true;
				/* need more data, client sends AUTH <mech> S :<data> */
				return;

			default:
				end_auth_session(source_p);
				sendto_one(source_p, form_str(ERR_SASLFAIL), me.name, nick);
				return;
			}
		}

		/* no data provided with initial, mark continuing */
		source_p->localClient->sess->continuing = true;
		return;
	}

	/* Subsequent step (S) */
	if (source_p->localClient->sess == NULL ||
	    source_p->localClient->sess->mech == NULL)
	{
		sendto_one(source_p, form_str(ERR_SASLFAIL), me.name, nick);
		return;
	}

	if (data == NULL || *data == '\0')
	{
		end_auth_session(source_p);
		sendto_one(source_p, form_str(ERR_SASLFAIL), me.name, nick);
		return;
	}

	int step_dec_len;
	unsigned char *step_dec_buf = op_base64_decode(
		(const unsigned char *)data, strlen(data), &step_dec_len);

	const struct sasl_input_buf cont_in = {
		.buf = step_dec_buf,
		.len = step_dec_len,
	};

	struct sasl_output_buf cont_out = { 0 };
	enum sasl_mechanism_result cont_ret =
		source_p->localClient->sess->mech->step_fn(
			source_p->localClient->sess, &cont_in, &cont_out);

	op_free(step_dec_buf);
	op_free(cont_out.buf);

	switch (cont_ret)
	{
	case SASL_MRESULT_SUCCESS:
		login_auth_session(source_p);

		if (source_p->user != NULL && *source_p->user->suser)
			sendto_one(source_p, form_str(RPL_LOGGEDIN),
				   me.name, nick,
				   nick,
				   EmptyString(source_p->username) ? "*" : source_p->username,
				   EmptyString(source_p->host) ? "*" : source_p->host,
				   source_p->user->suser, source_p->user->suser);

		sendto_one(source_p, form_str(RPL_SASLSUCCESS), me.name, nick);
		return;

	case SASL_MRESULT_CONTINUE:
		/* more data needed */
		return;

	default:
		end_auth_session(source_p);
		sendto_one(source_p, form_str(ERR_SASLFAIL), me.name, nick);
		return;
	}
}
