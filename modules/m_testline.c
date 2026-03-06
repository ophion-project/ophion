/* modules/m_testline.c
 *
 *  Copyright (C) 2004 Lee Hardy <lee@leeh.co.uk>
 *  Copyright (C) 2004-2005 ircd-ratbox development team
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1.Redistributions of source code must retain the above copyright notice,
 *   this list of conditions and the following disclaimer.
 * 2.Redistributions in binary form must reproduce the above copyright
 *   notice, this list of conditions and the following disclaimer in the
 *   documentation and/or other materials provided with the distribution.
 * 3.The name of the author may not be used to endorse or promote products
 *   derived from this software without specific prior written permission.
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
#include "send.h"
#include "client.h"
#include "modules.h"
#include "msg.h"
#include "hash.h"
#include "hostmask.h"
#include "numeric.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "reject.h"

static const char testline_desc[] =
	"Provides TESTLINE and TESTGECOS for testing I/K/D/X-lines and RESVs";

static void mo_testline(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void mo_testgecos(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message testline_msgtab = {
	"TESTLINE", 0, 0, 0, 0,
	{mg_unreg, mg_not_oper, mg_ignore, mg_ignore, mg_ignore, {mo_testline, 2}}
};
struct Message testgecos_msgtab = {
	"TESTGECOS", 0, 0, 0, 0,
	{mg_unreg, mg_not_oper, mg_ignore, mg_ignore, mg_ignore, {mo_testgecos, 2}}
};

mapi_clist_av1 testline_clist[] = { &testline_msgtab, &testgecos_msgtab, NULL };

DECLARE_MODULE_AV2(testline, NULL, NULL, testline_clist, NULL, NULL, NULL, NULL, testline_desc);

/*
 * mo_testline
 *      parv[1] = [nick!]user@host or channel name
 *
 * Tests whether a given mask matches any active D-line, K-line, reject/throttle
 * cache entry, nick RESV, channel RESV, or auth{} I-line.
 * Requires the "oper:info" privilege.
 */
static void
mo_testline(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	struct ConfItem *aconf, *resv_p;
	struct op_sockaddr_storage ip;
	char user_buf[USERLEN + 1], notilde_buf[USERLEN + 1];
	const char *name = NULL;
	const char *username = NULL;
	const char *host;
	char *mask, *p;
	int host_mask, type, duration;
	char *puser, *phost, *reason, *operreason;
	char reasonbuf[BUFSIZE];

	if (!HasPrivilege(source_p, "oper:info"))
	{
		sendto_one(source_p, form_str(ERR_NOPRIVS),
			me.name, source_p->name, "testline");
		return;
	}

	mask = LOCAL_COPY(parv[1]);

	/* Channel RESV check */
	if (IsChannelName(mask))
	{
		resv_p = hash_find_resv(mask);
		if (resv_p != NULL)
		{
			sendto_one(source_p, form_str(RPL_TESTLINE),
				me.name, source_p->name,
				resv_p->hold ? 'q' : 'Q',
				resv_p->hold ? (long)((resv_p->hold - op_current_time()) / 60) : 0L,
				resv_p->host, resv_p->passwd);
			resv_p->port--;
		}
		else
			sendto_one(source_p, form_str(RPL_NOTESTLINE),
				me.name, source_p->name, parv[1]);
		return;
	}

	/* Split optional nick! prefix */
	p = strchr(mask, '!');
	if (p != NULL)
	{
		*p++ = '\0';
		name = mask;
		mask = p;
		if (EmptyString(mask))
			return;
	}

	/* Split user@host */
	p = strchr(mask, '@');
	if (p != NULL)
	{
		*p++ = '\0';
		username = mask;
		host = p;
		if (EmptyString(host))
			return;
	}
	else
		host = mask;

	/* D-line / reject-cache / throttle check on bare IP */
	type = parse_netmask(host, &ip, &host_mask);
	if (type != HM_HOST)
	{
		int af = (type == HM_IPV6) ? AF_INET6 : AF_INET;
		aconf = find_dline((struct sockaddr *)&ip, af);

		if (aconf != NULL && (aconf->status & CONF_DLINE))
		{
			get_printable_kline(source_p, aconf, &phost, &reason, &puser, &operreason);
			snprintf(reasonbuf, sizeof(reasonbuf), "%s%s%s",
				reason,
				operreason ? "|" : "",
				operreason ? operreason : "");
			sendto_one(source_p, form_str(RPL_TESTLINE),
				me.name, source_p->name,
				(aconf->flags & CONF_FLAGS_TEMPORARY) ? 'd' : 'D',
				(aconf->flags & CONF_FLAGS_TEMPORARY)
					? (long)((aconf->hold - op_current_time()) / 60) : 0L,
				phost, reasonbuf);
			return;
		}

		if (aconf == NULL && (duration = is_reject_ip((struct sockaddr *)&ip)))
			sendto_one(source_p, form_str(RPL_TESTLINE),
				me.name, source_p->name,
				'!', duration / 60L, host, "Reject cache");

		if (aconf == NULL && (duration = is_throttle_ip((struct sockaddr *)&ip)))
			sendto_one(source_p, form_str(RPL_TESTLINE),
				me.name, source_p->name,
				'!', duration / 60L, host, "Throttled");
	}

	/* Build user strings for address-conf lookup */
	if (username != NULL)
	{
		op_strlcpy(user_buf,     username, sizeof(user_buf));
		op_strlcpy(notilde_buf,
			*username == '~' ? username + 1 : username,
			sizeof(notilde_buf));
	}
	else
	{
		op_strlcpy(user_buf,     "dummy", sizeof(user_buf));
		op_strlcpy(notilde_buf,  "dummy", sizeof(notilde_buf));
	}

	aconf = find_address_conf(host, NULL, user_buf, notilde_buf,
		(type != HM_HOST) ? (struct sockaddr *)&ip : NULL,
		(type != HM_HOST) ? ((type == HM_IPV6) ? AF_INET6 : AF_INET) : 0,
		NULL);

	if (aconf != NULL && (aconf->status & CONF_KILL))
	{
		static char kbuf[HOSTLEN + USERLEN + 2];
		get_printable_kline(source_p, aconf, &phost, &reason, &puser, &operreason);
		snprintf(kbuf, sizeof(kbuf), "%s@%s", puser, phost);
		snprintf(reasonbuf, sizeof(reasonbuf), "%s%s%s",
			reason,
			operreason ? "|" : "",
			operreason ? operreason : "");
		sendto_one(source_p, form_str(RPL_TESTLINE),
			me.name, source_p->name,
			(aconf->flags & CONF_FLAGS_TEMPORARY) ? 'k' : 'K',
			(aconf->flags & CONF_FLAGS_TEMPORARY)
				? (long)((aconf->hold - op_current_time()) / 60) : 0L,
			kbuf, reasonbuf);
		return;
	}

	/* Nick RESV check */
	if (name != NULL && (resv_p = find_nick_resv(name)) != NULL)
	{
		sendto_one(source_p, form_str(RPL_TESTLINE),
			me.name, source_p->name,
			resv_p->hold ? 'q' : 'Q',
			resv_p->hold ? (long)((resv_p->hold - op_current_time()) / 60) : 0L,
			resv_p->host, resv_p->passwd);
		resv_p->port--;
		return;
	}

	/* Report I-line if present */
	if (aconf != NULL && (aconf->status & CONF_CLIENT))
	{
		sendto_one_numeric(source_p, RPL_STATSILINE, form_str(RPL_STATSILINE),
			aconf->info.name,
			EmptyString(aconf->spasswd) ? "<NULL>" : aconf->spasswd,
			show_iline_prefix(source_p, aconf, aconf->user),
			aconf->host, aconf->port, aconf->className);
		return;
	}

	sendto_one(source_p, form_str(RPL_NOTESTLINE),
		me.name, source_p->name, parv[1]);
}

/*
 * mo_testgecos
 *      parv[1] = GECOS string to test
 *
 * Checks whether the given GECOS string matches an active X-line.
 * Requires the "oper:info" privilege.
 */
static void
mo_testgecos(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	struct ConfItem *aconf;

	if (!HasPrivilege(source_p, "oper:info"))
	{
		sendto_one(source_p, form_str(ERR_NOPRIVS),
			me.name, source_p->name, "testline");
		return;
	}

	aconf = find_xline(parv[1], 0);
	if (aconf == NULL)
	{
		sendto_one(source_p, form_str(RPL_NOTESTLINE),
			me.name, source_p->name, parv[1]);
		return;
	}

	sendto_one(source_p, form_str(RPL_TESTLINE),
		me.name, source_p->name,
		aconf->hold ? 'x' : 'X',
		aconf->hold ? (long)((aconf->hold - op_current_time()) / 60) : 0L,
		aconf->host, aconf->passwd);
}
