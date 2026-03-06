/* modules/m_cap.c
 *
 *  Copyright (C) 2005 Lee Hardy <lee@leeh.co.uk>
 *  Copyright (C) 2005 ircd-ratbox development team
 *  Copyright (C) 2016 William Pitcock <nenolod@dereferenced.org>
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
#include "class.h"
#include "client.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "s_serv.h"
#include "s_user.h"
#include "send.h"
#include "s_conf.h"
#include "hash.h"

static const char cap_desc[] = "Provides the CAP command for client capability negotiation";

typedef int (*bqcmp)(const void *, const void *);

static void m_cap(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message cap_msgtab = {
	"CAP", 0, 0, 0, 0,
	{{m_cap, 2}, {m_cap, 2}, mg_ignore, mg_ignore, mg_ignore, {m_cap, 2}}
};

mapi_clist_av1 cap_clist[] = { &cap_msgtab, NULL };

DECLARE_MODULE_AV2(cap, NULL, NULL, cap_clist, NULL, NULL, NULL, NULL, cap_desc);

#define IsCapableEntry(c, e)	IsCapable(c, 1 << (e)->value)
#define HasCapabilityFlag(c, f)	((c)->ownerdata != NULL && \
	(((struct ClientCapability *)(c)->ownerdata)->flags & (f)) == (f))

/*
 * clicap_visible - returns true if cap is visible to this client.
 * Orphaned caps are never visible; caps with a custom visible() callback
 * defer to that callback.
 */
static inline int
clicap_visible(struct Client *client_p, const struct CapabilityEntry *cap)
{
	struct ClientCapability *clicap;

	if (cap->flags & CAP_ORPHANED)
		return 0;

	if (cap->ownerdata == NULL)
		return 1;

	clicap = cap->ownerdata;
	if (clicap->visible == NULL)
		return 1;

	return clicap->visible(client_p);
}

/*
 * clicap_find - iterate a space-separated capability token list.
 *
 * Pass the input buffer on the first call and NULL on subsequent calls.
 * On return, *negate is set if the token was preceded by '-'.
 * *finished is set to 1 when no more tokens remain.
 */
static struct CapabilityEntry *
clicap_find(const char *data, int *negate, int *finished)
{
	static char buf[BUFSIZE];
	static char *pos;
	struct CapabilityEntry *cap;
	char *sep;

	*negate = 0;

	if (data)
	{
		op_strlcpy(buf, data, sizeof(buf));
		pos = buf;
	}

	if (*finished)
		return NULL;

	while (*pos && IsSpace(*pos))
		pos++;

	if (EmptyString(pos))
	{
		*finished = 1;
		return NULL;
	}

	if (*pos == '-')
	{
		*negate = 1;
		pos++;
		if (*pos == '\0')
			return NULL;
	}

	sep = strchr(pos, ' ');
	if (sep)
		*sep++ = '\0';

	cap = capability_find(cli_capindex, pos);
	if (cap)
	{
		if (sep)
			pos = sep;
		else
			*finished = 1;
	}

	return cap;
}

/*
 * clicap_generate - send a CAP subcommand reply listing capabilities.
 *
 * flags == 0  : list all caps (LS)
 * flags == -1 : client has no caps at all (LIST with none set)
 * flags >  0  : list only caps matching the bitmask (LIST)
 */
static void
clicap_generate(struct Client *source_p, const char *subcmd, int flags)
{
	static char prefix[DATALEN + 1];
	static char list[DATALEN + 1];
	const char *continuation = " * :";
	const char *terminator = " :";
	int prefix_len;
	int max_list;
	struct CapabilityEntry *entry;
	op_dictionary_iter iter;

	prefix[0] = '\0';
	prefix_len = op_snprintf_try_append(prefix, sizeof(prefix),
		":%s CAP %s %s",
		me.name,
		EmptyString(source_p->name) ? "*" : source_p->name,
		subcmd);

	if (flags == -1 || prefix_len < 0)
	{
		sendto_one(source_p, "%s%s", prefix, terminator);
		return;
	}

	list[0] = '\0';
	max_list = (int)sizeof(prefix) - prefix_len - (int)strlen(continuation);

	OP_DICTIONARY_FOREACH(entry, &iter, cli_capindex->cap_dict)
	{
		struct ClientCapability *clicap = entry->ownerdata;
		const char *data = NULL;

		if (flags && !IsCapableEntry(source_p, entry))
			continue;

		if (!clicap_visible(source_p, entry))
			continue;

		if (!flags && (source_p->flags & FLAGS_CLICAP_DATA) &&
		    clicap != NULL && clicap->data != NULL)
			data = clicap->data(source_p);

		for (int attempt = 0; attempt < 2; attempt++)
		{
			if (op_snprintf_try_append(list, max_list, "%s%s%s%s",
					list[0] == '\0' ? "" : " ",
					entry->cap,
					data != NULL ? "=" : "",
					data != NULL ? data : "") < 0
					&& list[0] != '\0')
			{
				if (!(source_p->flags & FLAGS_CLICAP_DATA))
					break;

				sendto_one(source_p, "%s%s%s", prefix, continuation, list);
				list[0] = '\0';
			}
			else
				break;
		}
	}

	sendto_one(source_p, "%s%s%s", prefix, terminator, list);
}

static void
cap_ack(struct Client *source_p, const char *arg)
{
	struct CapabilityEntry *cap;
	int capadd = 0, capdel = 0;
	int finished = 0, negate;

	if (EmptyString(arg))
		return;

	for (cap = clicap_find(arg, &negate, &finished); cap;
	     cap = clicap_find(NULL, &negate, &finished))
	{
		if (!IsCapableEntry(source_p, cap))
			continue;

		if (negate)
		{
			if (HasCapabilityFlag(cap, CLICAP_FLAGS_STICKY))
				continue;
			capdel |= (1 << cap->value);
		}
		else
			capadd |= (1 << cap->value);
	}

	source_p->localClient->caps |= capadd;
	source_p->localClient->caps &= ~capdel;
}

static void
cap_end(struct Client *source_p, const char *arg)
{
	if (IsRegistered(source_p))
		return;

	source_p->flags &= ~FLAGS_CLICAP;

	if (source_p->name[0] && (source_p->flags & FLAGS_SENTUSER))
		register_local_user(source_p, source_p);
}

static void
cap_list(struct Client *source_p, const char *arg)
{
	clicap_generate(source_p, "LIST",
		source_p->localClient->caps ? source_p->localClient->caps : -1);
}

static void
cap_ls(struct Client *source_p, const char *arg)
{
	int version = 301;

	if (!IsRegistered(source_p))
		source_p->flags |= FLAGS_CLICAP;

	if (!EmptyString(arg))
		version = (int)strtol(arg, NULL, 10);

	if (version >= 302)
	{
		source_p->flags |= FLAGS_CLICAP_DATA;
		source_p->localClient->caps |= CLICAP_CAP_NOTIFY;
	}

	clicap_generate(source_p, "LS", 0);
}

static void
cap_req(struct Client *source_p, const char *arg)
{
	static char prefix[DATALEN + 1];
	static char lists[2][DATALEN + 1];
	const char *continuation = " * :";
	const char *terminator = " :";
	int prefix_len;
	int max_list;
	struct CapabilityEntry *cap;
	int slot = 0;
	int capadd = 0, capdel = 0;
	int finished = 0, negate;

	if (!IsRegistered(source_p))
		source_p->flags |= FLAGS_CLICAP;

	if (EmptyString(arg))
		return;

	prefix[0] = '\0';
	prefix_len = op_snprintf_try_append(prefix, sizeof(prefix),
		":%s CAP %s ACK",
		me.name,
		EmptyString(source_p->name) ? "*" : source_p->name);

	lists[0][0] = '\0';
	lists[1][0] = '\0';
	max_list = (int)sizeof(prefix) - prefix_len - (int)strlen(continuation);

	for (cap = clicap_find(arg, &negate, &finished); cap;
	     cap = clicap_find(NULL, &negate, &finished))
	{
		const char *type;

		if (negate)
		{
			if (HasCapabilityFlag(cap, CLICAP_FLAGS_STICKY))
			{
				finished = 0;
				break;
			}
			type = "-";
			capdel |= (1 << cap->value);
		}
		else
		{
			if (!clicap_visible(source_p, cap))
			{
				finished = 0;
				break;
			}
			type = "";
			capadd |= (1 << cap->value);
		}

		if (HasCapabilityFlag(cap, CLICAP_FLAGS_REQACK))
			type = "~";

		for (int attempt = 0; attempt < 2; attempt++)
		{
			if (op_snprintf_try_append(lists[slot], max_list, "%s%s%s",
					lists[slot][0] == '\0' ? "" : " ",
					type,
					cap->cap) < 0
					&& lists[slot][0] != '\0')
			{
				if (!(source_p->flags & FLAGS_CLICAP_DATA))
					break;

				if (slot < 1)
					slot++;
				else
					break;

				lists[slot][0] = '\0';
			}
			else
				break;
		}
	}

	if (!finished)
	{
		sendto_one(source_p, ":%s CAP %s NAK :%s",
			me.name,
			EmptyString(source_p->name) ? "*" : source_p->name,
			arg);
		return;
	}

	if (slot)
	{
		sendto_one(source_p, "%s%s%s", prefix, continuation, lists[0]);
		sendto_one(source_p, "%s%s%s", prefix, terminator, lists[1]);
	}
	else
		sendto_one(source_p, "%s%s%s", prefix, terminator, lists[0]);

	source_p->localClient->caps |= capadd;
	source_p->localClient->caps &= ~capdel;
}

/* Dispatch table — must remain in strict alphabetical order for bsearch. */
static struct cap_cmd
{
	const char *name;
	void (*handler)(struct Client *, const char *);
} cap_cmdtable[] = {
	{ "ACK",	cap_ack  },
	{ "END",	cap_end  },
	{ "LIST",	cap_list },
	{ "LS",		cap_ls   },
	{ "REQ",	cap_req  },
};

static int
cap_cmd_cmp(const char *key, const struct cap_cmd *entry)
{
	return irccmp(key, entry->name);
}

static void
m_cap(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	struct cap_cmd *cmd;

	cmd = bsearch(parv[1], cap_cmdtable,
		sizeof(cap_cmdtable) / sizeof(cap_cmdtable[0]),
		sizeof(cap_cmdtable[0]),
		(bqcmp)cap_cmd_cmp);

	if (cmd == NULL)
	{
		sendto_one(source_p, form_str(ERR_INVALIDCAPCMD),
			me.name,
			EmptyString(source_p->name) ? "*" : source_p->name,
			parv[1]);
		return;
	}

	cmd->handler(source_p, parv[2]);
}
