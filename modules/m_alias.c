/* modules/m_alias.c - main module for aliases
 * Copyright (c) 2016 Elizabeth Myers <elizabeth@interlinked.me>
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
#include "parse.h"
#include "msg.h"
#include "modules.h"
#include "s_conf.h"
#include "s_serv.h"
#include "hash.h"
#include "ircd.h"
#include "match.h"
#include "numeric.h"
#include "send.h"
#include "packet.h"
#include "s_assert.h"

static const char alias_desc[] = "Provides the system for services aliases";

static int  _modinit(void);
static void _moddeinit(void);
static void reload_aliases(void *data);
static void m_alias(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

mapi_hfn_list_av1 alias_hfnlist[] = {
	{ "rehash",  reload_aliases, HOOK_NORMAL },
	{ NULL,      NULL,           HOOK_NORMAL },
};

DECLARE_MODULE_AV2(alias, _modinit, _moddeinit, NULL, NULL, alias_hfnlist, NULL, NULL, alias_desc);

/* List of dynamically registered Message structs, one per alias entry. */
static op_dlink_list alias_messages;

/* Handler table applied to every alias Message. */
static const struct MessageEntry alias_msgtab[] =
	{ {m_alias, 2}, {m_alias, 2}, mg_ignore, mg_ignore, mg_ignore, {m_alias, 2} };

/*
 * create_aliases - walk alias_dict and register a Message for each entry.
 *
 * The command name string is stored immediately after the Message struct in
 * the same allocation so that it stays valid for the lifetime of the message
 * registration (the alias_dict entry may be freed during a rehash before we
 * get a chance to deregister).
 */
static void
create_aliases(void)
{
	op_dictionary_iter iter;
	struct alias_entry *alias;

	s_assert(op_dlink_list_length(&alias_messages) == 0);

	OP_DICTIONARY_FOREACH(alias, &iter, alias_dict) {
		size_t namelen = strlen(alias->name);
		struct Message *msg = op_malloc(sizeof(*msg) + namelen + 1);
		char *cmd = (char *)msg + sizeof(*msg);

		memcpy(cmd, alias->name, namelen + 1);
		msg->cmd = cmd;
		memcpy(msg->handlers, alias_msgtab, sizeof(alias_msgtab));

		mod_add_cmd(msg);
		op_dlinkAddAlloc(msg, &alias_messages);
	}
}

/*
 * destroy_aliases - deregister and free every alias Message.
 */
static void
destroy_aliases(void)
{
	op_dlink_node *ptr, *nptr;

	OP_DLINK_FOREACH_SAFE(ptr, nptr, alias_messages.head) {
		mod_del_cmd((struct Message *)ptr->data);
		op_free(ptr->data);
		op_dlinkDestroy(ptr, &alias_messages);
	}
}

static int
_modinit(void)
{
	create_aliases();
	return 0;
}

static void
_moddeinit(void)
{
	destroy_aliases();
}

/* Rehash hook — tear down the current alias set and rebuild from the new config. */
static void
reload_aliases(void *data)
{
	(void)data;
	destroy_aliases();
	create_aliases();
}

/*
 * m_alias - handler invoked for every dynamically registered alias command.
 *
 * Looks up the alias entry from the parsed command name, resolves the target
 * (either a user@server pair or a services nick), then forwards parv[1] as a
 * PRIVMSG to that target.
 */
static void
m_alias(struct MsgBuf *msgbuf, struct Client *client_p, struct Client *source_p,
        int parc, const char **parv)
{
	struct alias_entry *aptr = op_dictionary_retrieve(alias_dict, msgbuf->cmd);

	if (aptr == NULL) {
		/* Should not happen: we only register commands that exist in alias_dict. */
		if (IsPerson(client_p))
			sendto_one(client_p, form_str(ERR_UNKNOWNCOMMAND),
			           me.name, client_p->name, msgbuf->cmd);
		return;
	}

	if (!IsFloodDone(client_p) && client_p->localClient->receiveM > 20)
		flood_endgrace(client_p);

	/* Distinguish "user@server" targets from plain services nicks. */
	char *at = strchr(aptr->target, '@');
	struct Client *target_p;

	if (at != NULL) {
		/* user@server form — target the server, not ourself. */
		target_p = find_server(NULL, at + 1);
		if (target_p != NULL && IsMe(target_p))
			target_p = NULL;
	} else {
		/* Plain nick — must be a services client (+S). */
		target_p = find_named_person(aptr->target);
		if (target_p != NULL && !IsService(target_p))
			target_p = NULL;
	}

	if (target_p == NULL) {
		sendto_one_numeric(client_p, ERR_SERVICESDOWN,
		                   form_str(ERR_SERVICESDOWN), aptr->target);
		return;
	}

	msgbuf_reconstruct_tail(msgbuf, 1);
	if (EmptyString(parv[1])) {
		sendto_one(client_p, form_str(ERR_NOTEXTTOSEND), me.name, target_p->name);
		return;
	}

	sendto_one(target_p, ":%s PRIVMSG %s :%s",
	           get_id(client_p, target_p),
	           at != NULL ? aptr->target : get_id(target_p, target_p),
	           parv[1]);
}
