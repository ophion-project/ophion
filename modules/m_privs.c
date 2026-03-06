/*
 * m_privs.c: Shows effective operator privileges
 *
 * Copyright (C) 2008 Jilles Tjoelker
 * Copyright (C) 2008 charybdis development team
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
#include "client.h"
#include "numeric.h"
#include "send.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "hash.h"

static const char privs_desc[] =
	"Provides the PRIVS command to inspect an operator's effective privileges";

static void m_privs(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void me_privs(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void mo_privs(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message privs_msgtab = {
	"PRIVS", 0, 0, 0, 0,
	{mg_unreg, {m_privs, 0}, mg_ignore, mg_ignore, {me_privs, 0}, {mo_privs, 0}}
};

mapi_clist_av1 privs_clist[] = { &privs_msgtab, NULL };

DECLARE_MODULE_AV2(privs, NULL, NULL, privs_clist, NULL, NULL, NULL, NULL, privs_desc);

/* Mapping from auth-client flags to privilege name strings. */
struct auth_flag_entry
{
	const char *name;
	uint64_t flag;
};

static const struct auth_flag_entry auth_flags[] = {
	{ "resv_exempt",	FLAGS_EXEMPTRESV	},
	{ "kline_exempt",	FLAGS_EXEMPTKLINE	},
	{ "flood_exempt",	FLAGS_EXEMPTFLOOD	},
	{ "spambot_exempt",	FLAGS_EXEMPTSPAMBOT	},
	{ "shide_exempt",	FLAGS_EXEMPTSHIDE	},
	{ "jupe_exempt",	FLAGS_EXEMPTJUPE	},
	{ "extend_chans",	FLAGS_EXTENDCHANS	},
	{ NULL, 0 }
};

/*
 * append_priv - append a privilege token to the output buffer.
 * Flushes the buffer via RPL_PRIVS if the new token would overflow the line.
 */
static void
append_priv(struct Client *source_p, struct Client *target_p, char *buf,
	const char *tok1, const char *tok2)
{
	size_t srclen = strlen(source_p->name);
	if (srclen < 9)
		srclen = 9;
	size_t limit = 499 - strlen(me.name) - srclen - strlen(target_p->name);

	if (strlen(tok1) + strlen(tok2) + strlen(buf) + 1 > limit)
	{
		sendto_one_numeric(source_p, RPL_PRIVS, "%s :* %s", target_p->name, buf);
		buf[0] = '\0';
	}

	if (buf[0] != '\0')
		op_strlcat(buf, " ", BUFSIZE);
	op_strlcat(buf, tok1, BUFSIZE);
	op_strlcat(buf, tok2, BUFSIZE);
}

static void
show_privs(struct Client *source_p, struct Client *target_p)
{
	char buf[BUFSIZE];

	buf[0] = '\0';

	/* Individual privilege names from the privset. */
	if (target_p->user->privset)
	{
		for (char *tok = target_p->user->privset->privs; tok != NULL;
		     tok = strchr(tok, ' '), tok ? tok++ : tok)
		{
			char *space = strchr(tok, ' ');
			if (space)
				*space = '\0';
			append_priv(source_p, target_p, buf, tok, "");
			if (space)
				*space = ' ';
		}
	}

	if (IsOper(target_p))
	{
		if (target_p->user->opername)
			append_priv(source_p, target_p, buf, "operator:", target_p->user->opername);
		if (target_p->user->privset)
			append_priv(source_p, target_p, buf, "privset:", target_p->user->privset->name);
	}

	for (const struct auth_flag_entry *fe = auth_flags; fe->name != NULL; fe++)
	{
		if (target_p->flags & fe->flag)
			append_priv(source_p, target_p, buf, fe->name, "");
	}

	if (buf[0] != '\0')
		sendto_one_numeric(source_p, RPL_PRIVS, "%s :%s", target_p->name, buf);
}

/* me_privs - server-to-server ENCAP PRIVS handler */
static void
me_privs(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	struct Client *target_p;

	if (!IsOper(source_p) || parc < 2 || EmptyString(parv[1]))
		return;

	target_p = find_person(parv[1]);
	if (target_p != NULL)
		show_privs(source_p, target_p);
}

/* mo_privs - oper PRIVS command handler */
static void
mo_privs(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	struct Client *target_p;
	struct Client *server_p;

	if (parc < 2 || EmptyString(parv[1]))
	{
		target_p = server_p = source_p;
	}
	else if (parc >= 3)
	{
		server_p = find_named_client(parv[1]);
		target_p = find_named_person(parv[2]);
		if (server_p == NULL || target_p == NULL)
		{
			sendto_one_numeric(source_p, ERR_NOSUCHNICK,
				form_str(ERR_NOSUCHNICK), parv[1]);
			return;
		}
	}
	else
	{
		server_p = target_p = find_named_person(parv[1]);
		if (target_p == NULL)
		{
			sendto_one_numeric(source_p, ERR_NOSUCHNICK,
				form_str(ERR_NOSUCHNICK), parv[1]);
			return;
		}
	}

	if (target_p != source_p && !HasPrivilege(source_p, "oper:info"))
	{
		sendto_one(source_p, form_str(ERR_NOPRIVS),
			me.name, source_p->name, "privs");
		return;
	}

	if (!IsServer(server_p))
		server_p = server_p->servptr;

	if (IsMe(server_p))
		show_privs(source_p, target_p);
	else
		sendto_one(server_p, ":%s ENCAP %s PRIVS %s",
			get_id(source_p, server_p),
			server_p->name,
			use_id(target_p));
}

/* m_privs - unprivileged user PRIVS (self-query only) */
static void
m_privs(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	if (parc >= 2 && !EmptyString(parv[1]) && irccmp(parv[1], source_p->name))
	{
		sendto_one_numeric(source_p, ERR_NOPRIVILEGES, form_str(ERR_NOPRIVILEGES));
		return;
	}

	show_privs(source_p, source_p);
}
