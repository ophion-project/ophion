/*
 *  ircd-ratbox: A slightly useful ircd.
 *  m_challenge.c: Allows an IRC Operator to securely authenticate.
 *
 *  Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 *  Copyright (C) 1996-2002 Hybrid Development Team
 *  Copyright (C) 2002-2005 ircd-ratbox development team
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
#include "client.h"
#include "ircd.h"
#include "modules.h"
#include "numeric.h"
#include "send.h"
#include "s_conf.h"
#include "msg.h"
#include "parse.h"
#include "match.h"
#include "logger.h"
#include "s_user.h"
#include "cache.h"
#include "s_newconf.h"
#include "auth_oper.h"

#define CHALLENGE_WIDTH BUFSIZE - (NICKLEN + HOSTLEN + 12)
#define CHALLENGE_EXPIRES	180	/* 180 seconds should be more than long enough */

static const char challenge_desc[] =
	"Provides the CHALLENGE command for certificate-fingerprint oper authentication";

static void m_challenge(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message challenge_msgtab = {
	"CHALLENGE", 0, 0, 0, 0,
	{mg_unreg, {m_challenge, 2}, mg_ignore, mg_ignore, mg_ignore, {m_challenge, 2}}
};

mapi_clist_av1 challenge_clist[] = { &challenge_msgtab, NULL };

DECLARE_MODULE_AV2(challenge, NULL, NULL, challenge_clist, NULL, NULL, NULL, NULL, challenge_desc);

static void
cleanup_challenge(struct Client *target_p)
{
	if(target_p->localClient == NULL)
		return;

	op_free(target_p->localClient->challenge);
	op_free(target_p->user->opername);
	target_p->localClient->challenge = NULL;
	target_p->user->opername = NULL;
	target_p->localClient->chal_time = 0;
}

/*
 * m_challenge - oper authentication via certificate fingerprint
 * parv[1] = operator name (or +response for a pending challenge, kept for
 *           protocol compatibility, but no new challenges are issued)
 */
static void
m_challenge(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	struct oper_conf *oper_p;
	unsigned char *b_response;
	int len = 0;

	/* if theyre an oper, reprint oper motd and ignore */
	if(IsOper(source_p))
	{
		sendto_one(source_p, form_str(RPL_YOUREOPER), me.name, source_p->name);
		send_oper_motd(source_p);
		return;
	}

	if(*parv[1] == '+')
	{
		/* Ignore it if we aren't expecting this... -A1kmm */
		if(!source_p->localClient->challenge)
			return;

		if((op_current_time() - source_p->localClient->chal_time) > CHALLENGE_EXPIRES)
		{
			sendto_one(source_p, form_str(ERR_PASSWDMISMATCH), me.name, source_p->name);
			oper_log_failure(source_p, source_p->user->opername,
					 "challenge expired", "CHALLENGE");
			cleanup_challenge(source_p);
			return;
		}

		parv[1]++;
		b_response = op_base64_decode((const unsigned char *)parv[1], strlen(parv[1]), &len);

		if(b_response == NULL || len != SHA_DIGEST_LENGTH ||
		   memcmp(source_p->localClient->challenge, b_response, SHA_DIGEST_LENGTH))
		{
			sendto_one(source_p, form_str(ERR_PASSWDMISMATCH), me.name, source_p->name);
			oper_log_failure(source_p, source_p->user->opername,
					 "incorrect response", "CHALLENGE");
			op_free(b_response);
			cleanup_challenge(source_p);
			return;
		}

		op_free(b_response);

		oper_p = find_oper_conf(source_p->username, source_p->orighost,
					source_p->sockhost,
					source_p->user->opername);

		if(oper_p == NULL)
		{
			sendto_one_numeric(source_p, ERR_NOOPERHOST, form_str(ERR_NOOPERHOST));
			oper_log_failure(source_p, source_p->user->opername,
					 "user@host mismatch or no oper block", "CHALLENGE");
			return;
		}

		cleanup_challenge(source_p);

		oper_up(source_p, oper_p);
		oper_log_success(source_p, oper_p, "CHALLENGE");
		return;
	}

	cleanup_challenge(source_p);

	oper_p = find_oper_conf(source_p->username, source_p->orighost,
				source_p->sockhost, parv[1]);

	if(oper_p == NULL)
	{
		sendto_one_numeric(source_p, ERR_NOOPERHOST, form_str(ERR_NOOPERHOST));
		oper_log_failure(source_p, parv[1],
				 "user@host mismatch or no oper block", "CHALLENGE");
		return;
	}

	if(IsOperConfNeedSSL(oper_p) && !IsSSLClient(source_p))
	{
		sendto_one_numeric(source_p, ERR_NOOPERHOST, form_str(ERR_NOOPERHOST));
		oper_log_failure(source_p, parv[1], "missing SSL/TLS", "CHALLENGE");
		return;
	}

	if(oper_p->certfp != NULL)
	{
		if(!oper_check_certfp(source_p, oper_p))
		{
			sendto_one_numeric(source_p, ERR_NOOPERHOST, form_str(ERR_NOOPERHOST));
			oper_log_failure(source_p, parv[1],
					 "certificate fingerprint mismatch", "CHALLENGE");
			return;
		}

		/* certfp_only: fingerprint alone is sufficient — skip challenge/password */
		if(IsOperConfCertFPOnly(oper_p))
		{
			oper_up(source_p, oper_p);
			oper_log_success(source_p, oper_p, "CHALLENGE");
			return;
		}
	}

	sendto_one_notice(source_p, ":CHALLENGE requires certfp_only to be set in your oper{} block.");
}
