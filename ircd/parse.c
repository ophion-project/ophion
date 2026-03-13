/*
 * ophion: next-generation ircd.
 * parse.c: IRC message parser and command dispatcher.
 *
 * Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 * Copyright (C) 1996-2002 Hybrid Development Team
 * Copyright (C) 2002-2005 Ophion IRC Daemon development team
 * Copyright (C) 2007-2016 William Pitcock
 * Copyright (C) 2025      ophion development team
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
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#include "stdinc.h"
#include "parse.h"
#include "client.h"
#include "channel.h"
#include "hash.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "logger.h"
#include "s_stats.h"
#include "send.h"
#include "msg.h"
#include "msgbuf.h"
#include "s_conf.h"
#include "s_serv.h"
#include "packet.h"
#include "s_assert.h"

/* -------------------------------------------------------------------------
 * Command dictionaries
 * ---------------------------------------------------------------------- */

op_dictionary *cmd_dict   = NULL;
op_dictionary *alias_dict = NULL;

/* Client-initiated batch handler callback (set by modules, e.g. m_multiline). */
client_batch_handler_fn client_batch_handler = NULL;

/* -------------------------------------------------------------------------
 * Per-dispatch parse context
 *
 * Set before each command dispatch and cleared immediately after.
 * ---------------------------------------------------------------------- */

const struct MsgBuf *g_client_msgbuf          = NULL;
const char          *g_labeled_response_label  = NULL;
struct Client       *g_labeled_response_client = NULL;
bool                 g_labeled_response_used   = false;

static void
parse_ctx_setup(struct Client *from, const struct MsgBuf *msgbuf)
{
	if (!MyClient(from) || !IsPerson(from))
		return;

	if (IsCapable(from, CLICAP_MESSAGE_TAGS))
		g_client_msgbuf = msgbuf;

	for (size_t i = 0; i < msgbuf->n_tags; i++)
	{
		if (strcmp(msgbuf->tags[i].key, "label") == 0 &&
		    msgbuf->tags[i].value != NULL &&
		    IsCapable(from, CLICAP_LABELED_RESPONSE))
		{
			g_labeled_response_label  = msgbuf->tags[i].value;
			g_labeled_response_client = from;
			break;
		}
	}
}

static void
parse_ctx_clear(void)
{
	g_client_msgbuf           = NULL;
	g_labeled_response_label  = NULL;
	g_labeled_response_client = NULL;
	g_labeled_response_used   = false;
}

/* -------------------------------------------------------------------------
 * Internal prototypes
 * ---------------------------------------------------------------------- */

static void cancel_clients(struct Client *, struct Client *);
static void remove_unknown(struct Client *, const char *, const char *);
static void do_numeric(int, struct Client *, struct Client *, int, const char **);
static int  handle_command(struct Message *, struct MsgBuf *, struct Client *, struct Client *);

/* -------------------------------------------------------------------------
 * Public helpers
 * ---------------------------------------------------------------------- */

/*
 * reconstruct_parv - rebuild a space-separated parameter string.
 *
 * Returns a pointer to an internal static buffer; the caller must
 * consume the result before the next call to reconstruct_parv.
 */
char *
reconstruct_parv(int parc, const char *parv[])
{
	static char tmpbuf[EXT_BUFSIZE];

	op_strlcpy(tmpbuf, parv[0], EXT_BUFSIZE);
	for (int i = 1; i < parc; i++)
	{
		op_strlcat(tmpbuf, " ",     EXT_BUFSIZE);
		op_strlcat(tmpbuf, parv[i], EXT_BUFSIZE);
	}
	return tmpbuf;
}

/* -------------------------------------------------------------------------
 * parse() — main entry point from the packet layer
 * ---------------------------------------------------------------------- */

void
parse(struct Client *client_p, char *pbuffer, char *bufend)
{
	struct Client *from = client_p;
	struct MsgBuf  msgbuf;

	s_assert(MyConnect(client_p));
	s_assert(client_p->localClient->F != NULL);
	if (IsAnyDead(client_p))
		return;

	/* Strip trailing CR/LF (should be done before parse(), but be safe). */
	char *end = bufend - 1;
	if (*end == '\n')
		*end-- = '\0';
	if (*end == '\r')
		*end = '\0';

	int res = msgbuf_parse(&msgbuf, pbuffer);
	if (res)
	{
		ServerStats.is_empt++;
		if (IsClient(client_p) &&
		    (res == PARSE_UNTERMINATED_ORIGIN || res == PARSE_UNTERMINATED_TAGS))
			sendto_one(from, form_str(ERR_INPUTTOOLONG), me.name, from->name);
		return;
	}

	/* Resolve prefix to source client for server-originated messages. */
	if (msgbuf.origin != NULL && IsServer(client_p))
	{
		from = find_client(msgbuf.origin);
		if (from == NULL)
		{
			ServerStats.is_unpf++;
			remove_unknown(client_p, msgbuf.origin, pbuffer);
			return;
		}
		if (from->from != client_p)
		{
			ServerStats.is_wrdi++;
			cancel_clients(client_p, from);
			return;
		}
	}

	struct Message *mptr;
	int numeric = 0;

	if (IsDigit(*msgbuf.cmd) &&
	    IsDigit(*(msgbuf.cmd + 1)) &&
	    IsDigit(*(msgbuf.cmd + 2)))
	{
		mptr    = NULL;
		numeric = (int)strtol(msgbuf.cmd, NULL, 10);
		ServerStats.is_num++;
	}
	else
	{
		mptr = op_dictionary_retrieve(cmd_dict, msgbuf.cmd);
		if (!mptr || !mptr->cmd)
		{
			if (IsPerson(from))
				sendto_one(from, form_str(ERR_UNKNOWNCOMMAND),
					   me.name, from->name, msgbuf.cmd);
			ServerStats.is_unco++;
			return;
		}
	}

	if (mptr == NULL)
	{
		do_numeric(numeric, client_p, from, msgbuf.n_para, msgbuf.para);
		return;
	}

	/* Populate the per-dispatch parse context (message-tags, labeled-response). */
	parse_ctx_setup(from, &msgbuf);

	/*
	 * Client-initiated batch interception: if a local user's message
	 * carries a @batch= tag or is a BATCH command, hand it to the batch
	 * handler first.  The handler returns 1 to consume the message, 0 to
	 * fall through to normal dispatch.
	 */
	if (client_batch_handler && MyClient(from) && IsPerson(from))
	{
		bool has_batch_tag = false;
		for (size_t i = 0; i < msgbuf.n_tags; i++)
		{
			if (strcmp(msgbuf.tags[i].key, "batch") == 0)
			{
				has_batch_tag = true;
				break;
			}
		}

		if (has_batch_tag || strcasecmp(msgbuf.cmd, "BATCH") == 0)
		{
			if (client_batch_handler(&msgbuf, client_p, from))
			{
				parse_ctx_clear();
				return;
			}
		}
	}

	handle_command(mptr, &msgbuf, client_p, from);

	/*
	 * IRCv3 labeled-response §3.1: "If a server processes a labeled command
	 * and produces no response, it MUST send an empty ACK response."
	 *
	 * If the label was set but never consumed (no outbound message was
	 * tagged with the label), send the bare ACK now so the client knows
	 * the command was accepted.
	 */
	if (g_labeled_response_client != NULL &&
	    g_labeled_response_label  != NULL &&
	    !g_labeled_response_used &&
	    !IsAnyDead(g_labeled_response_client))
	{
		sendto_one(g_labeled_response_client, ":%s ACK", me.name);
	}

	/* msgbuf is stack-local; clear context before it goes out of scope. */
	parse_ctx_clear();
}

/* -------------------------------------------------------------------------
 * Command dispatch
 * ---------------------------------------------------------------------- */

static int
handle_command(struct Message *mptr, struct MsgBuf *msgbuf_p,
	       struct Client *client_p, struct Client *from)
{
	if (IsAnyDead(client_p))
		return -1;

	if (IsServer(client_p))
		mptr->rcount++;
	mptr->count++;

	struct MessageEntry ehandler = mptr->handlers[from->handler];
	MessageHandler handler = ehandler.handler;

	/* Enforce minimum parameter count. */
	if (msgbuf_p->n_para < ehandler.min_para ||
	    (ehandler.min_para && EmptyString(msgbuf_p->para[ehandler.min_para - 1])))
	{
		if (!IsServer(client_p))
		{
			sendto_one(client_p, form_str(ERR_NEEDMOREPARAMS),
				   me.name,
				   EmptyString(client_p->name) ? "*" : client_p->name,
				   mptr->cmd);
			return MyClient(client_p) ? 1 : -1;
		}

		sendto_realops_snomask(SNO_GENERAL, L_ALL,
			"Dropping server %s due to (invalid) command '%s'"
			" with only %zu arguments (expecting %zu).",
			client_p->name, mptr->cmd,
			msgbuf_p->n_para, ehandler.min_para);
		ilog(L_SERVER,
			"Insufficient parameters (%zu < %zu) for command '%s' from %s.",
			msgbuf_p->n_para, ehandler.min_para, mptr->cmd, client_p->name);

		char squitreason[80];
		snprintf(squitreason, sizeof squitreason,
			"Insufficient parameters (%zu < %zu) for command '%s'",
			msgbuf_p->n_para, ehandler.min_para, mptr->cmd);
		exit_client(client_p, client_p, client_p, squitreason);
		return -1;
	}

	(*handler)(msgbuf_p, client_p, from, msgbuf_p->n_para, msgbuf_p->para);
	return 1;
}

void
handle_encap(struct MsgBuf *msgbuf_p, struct Client *client_p,
	     struct Client *source_p, const char *command,
	     int parc, const char *parv[])
{
	struct Message *mptr = op_dictionary_retrieve(cmd_dict, command);
	if (mptr == NULL || mptr->cmd == NULL)
		return;

	struct MessageEntry ehandler = mptr->handlers[ENCAP_HANDLER];
	MessageHandler handler = ehandler.handler;

	if ((size_t)parc < ehandler.min_para ||
	    (ehandler.min_para && EmptyString(parv[ehandler.min_para - 1])))
		return;

	(*handler)(msgbuf_p, client_p, source_p, parc, parv);
}

/* -------------------------------------------------------------------------
 * Command registry
 * ---------------------------------------------------------------------- */

void
clear_hash_parse(void)
{
	cmd_dict = op_dictionary_create("command", op_dict_strcasecmp);
}

void
mod_add_cmd(struct Message *msg)
{
	s_assert(msg != NULL);
	if (msg == NULL)
		return;

	if (op_dictionary_find(cmd_dict, msg->cmd) != NULL)
	{
		ilog(L_MAIN, "Add command: %s already exists", msg->cmd);
		s_assert(0);
		return;
	}

	msg->count  = 0;
	msg->rcount = 0;
	msg->bytes  = 0;

	op_dictionary_add(cmd_dict, msg->cmd, msg);
}

void
mod_del_cmd(struct Message *msg)
{
	s_assert(msg != NULL);
	if (msg == NULL)
		return;

	if (op_dictionary_delete(cmd_dict, msg->cmd) == NULL)
	{
		ilog(L_MAIN, "Delete command: %s not found", msg->cmd);
		s_assert(0);
	}
}

/* -------------------------------------------------------------------------
 * Internal helpers
 * ---------------------------------------------------------------------- */

static void
cancel_clients(struct Client *client_p, struct Client *source_p)
{
	/*
	 * Fake prefix: can happen naturally during a burst on a nick
	 * collision with TS5.  We don't kill anyone; just log it.
	 */
	if (IsServer(source_p) || IsMe(source_p))
	{
		sendto_realops_snomask(SNO_DEBUG, L_ALL,
			"Message for %s[%s] from %s",
			source_p->name, source_p->from->name,
			client_p->name);
	}
	else
	{
		sendto_realops_snomask(SNO_DEBUG, L_ALL,
			"Message for %s[%s@%s!%s] from %s (TS, ignored)",
			source_p->name,
			source_p->username,
			source_p->host,
			source_p->from->name,
			client_p->name);
	}
}

static void
remove_unknown(struct Client *client_p, const char *lsender, const char *lbuffer)
{
	int slen = strlen(lsender);

	/*
	 * lsender classification:
	 *   meepfoo     — nickname  (ignore)
	 *   #XXXXXXXX   — UID (9 chars starting with digit) → KILL
	 *   #XX         — SID (3 chars starting with digit) → SQUIT
	 *   meep.foo    — server name (has dot)             → SQUIT
	 */
	if ((IsDigit(lsender[0]) && slen == 3) || strchr(lsender, '.') != NULL)
	{
		sendto_realops_snomask(SNO_DEBUG, L_ALL,
			"Unknown prefix (%s) from %s, Squitting %s",
			lbuffer, client_p->name, lsender);
		sendto_one(client_p,
			":%s SQUIT %s :(Unknown prefix (%s) from %s)",
			get_id(&me, client_p), lsender, lbuffer, client_p->name);
	}
	else if (!IsDigit(lsender[0]))
	{
		/* plain nickname — harmless, drop silently */
	}
	else if (slen != 9)
	{
		sendto_realops_snomask(SNO_DEBUG, L_ALL,
			"Invalid prefix (%s) from %s",
			lbuffer, client_p->name);
	}
	else
	{
		/* 9-char UID — look up the SID and KILL if reachable. */
		char sid[4];
		memcpy(sid, lsender, 3);
		sid[3] = '\0';
		struct Client *server = find_server(NULL, sid);
		if (server != NULL && server->from == client_p)
			sendto_one(client_p, ":%s KILL %s :%s (Unknown Client)",
				get_id(&me, client_p), lsender, me.name);
	}
}

/*
 * do_numeric - route an inbound numeric reply to its target.
 *
 * Numerics are mostly error reports; on any problem just drop silently.
 */
static void
do_numeric(int numeric, struct Client *client_p, struct Client *source_p,
	   int parc, const char *parv[])
{
	if (parc < 2 || !IsServer(source_p))
		return;

	/* Remap low-numbered numerics. */
	if (numeric < 100)
		numeric += 100;

	/*
	 * Build the parameter tail into a local buffer.
	 * Parameters [2 .. parc-2] are space-separated; parv[parc-1] is
	 * colon-prefixed.  A 1024-byte buffer is comfortably larger than any
	 * single IRC message body.
	 */
	char params[1024] = "";
	if (parc > 1)
	{
		char *t   = params;
		char *end = params + sizeof(params);
		for (int i = 2; i < parc - 1; i++)
		{
			int n = snprintf(t, (size_t)(end - t), " %s", parv[i]);
			if (n < 0 || n >= end - t)
				break;
			t += n;
		}
		snprintf(t, (size_t)(end - t), " :%s", parv[parc - 1]);
	}

	struct Client  *target_p;
	struct Channel *chptr;

	if ((target_p = find_client(parv[1])) != NULL)
	{
		if (IsMe(target_p))
		{
			/*
			 * We shouldn't receive numerics addressed to us.
			 * ERR_NOSUCHNICK and ERR_NOSUCHSERVER can occur
			 * legitimately during nick-collision resolution.
			 */
			if (numeric != ERR_NOSUCHNICK &&
			    numeric != ERR_NOSUCHSERVER)
				sendto_realops_snomask(SNO_GENERAL, L_ADMIN,
					"*** %s(via %s) sent a %03d numeric to me: %s",
					source_p->name, client_p->name, numeric, params);
			return;
		}

		if (target_p->from == client_p)
			/* Direction changed (nick collision?) — drop. */
			return;

		/* Suppress unknown-umode flag errors from broken servers. */
		if (numeric == ERR_UMODEUNKNOWNFLAG && MyClient(target_p))
			return;

		sendto_one(target_p, ":%s %03d %s%s",
			   get_id(source_p, target_p), numeric,
			   get_id(target_p, target_p), params);
	}
	else if ((chptr = find_channel(parv[1])) != NULL)
	{
		sendto_channel_flags(client_p, ALL_MEMBERS, source_p, chptr,
				     "%03d %s%s", numeric, chptr->chname, params);
	}
}

/* -------------------------------------------------------------------------
 * Standard message handler stubs
 * ---------------------------------------------------------------------- */

void
m_not_oper(struct MsgBuf *msgbuf_p, struct Client *client_p,
	   struct Client *source_p, int parc, const char *parv[])
{
	sendto_one_numeric(source_p, ERR_NOPRIVILEGES, form_str(ERR_NOPRIVILEGES));
}

void
m_unregistered(struct MsgBuf *msgbuf_p, struct Client *client_p,
	       struct Client *source_p, int parc, const char *parv[])
{
	if (IsAnyServer(client_p))
		return;

	/*
	 * Use number_of_nick_changes as a one-shot flag to throttle the
	 * ERR_NOTREGISTERED reply to once per unregistered connection.
	 * (The field is only meaningful after full registration.)
	 */
	if (client_p->localClient->number_of_nick_changes == 0)
	{
		sendto_one(client_p, form_str(ERR_NOTREGISTERED), me.name);
		client_p->localClient->number_of_nick_changes++;
	}
}

void
m_registered(struct MsgBuf *msgbuf_p, struct Client *client_p,
	     struct Client *source_p, int parc, const char *parv[])
{
	sendto_one(client_p, form_str(ERR_ALREADYREGISTRED), me.name, source_p->name);
}

void
m_ignore(struct MsgBuf *msgbuf_p, struct Client *client_p,
	 struct Client *source_p, int parc, const char *parv[])
{
	/* Intentionally empty — silently discards the command. */
}
