/*
 * ophion: next-generation ircd.
 * parse.h: IRC message parser declarations.
 *
 * Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 * Copyright (C) 1996-2002 Hybrid Development Team
 * Copyright (C) 2002-2004 ircd-ratbox development team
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

#ifndef OPHION_PARSE_H
#define OPHION_PARSE_H

#include "op_dictionary.h"

/* -------------------------------------------------------------------------
 * Forward declarations
 * ---------------------------------------------------------------------- */

struct Client;
struct Message;
struct MsgBuf;

/* -------------------------------------------------------------------------
 * Command dictionary handles
 * ---------------------------------------------------------------------- */

extern op_dictionary *cmd_dict;    /* registered IRC commands */
extern op_dictionary *alias_dict;  /* server-side command aliases */

/* -------------------------------------------------------------------------
 * Parse context globals
 *
 * Set before each command dispatch and cleared immediately after.
 * parse.c owns these; send.c and command modules access them via externs.
 * ---------------------------------------------------------------------- */

/* Incoming client MsgBuf (message-tags): used to forward client-only tags. */
extern const struct MsgBuf *g_client_msgbuf;

/* IRCv3 labeled-response: the label string and originating client. */
extern const char    *g_labeled_response_label;
extern struct Client *g_labeled_response_client;

/*
 * Set to true by maybe_inject_label() the first time a label= tag is
 * successfully attached to an outbound message during this dispatch.
 * parse() uses this to detect when a labeled command produced no output
 * and must send the mandatory empty ACK response.
 */
extern bool g_labeled_response_used;

/* -------------------------------------------------------------------------
 * Client-initiated batch handler
 *
 * Called from parse() before normal command dispatch when a local client's
 * message has a @batch= tag or is a BATCH command.
 *
 * Returns 1 if the message was consumed (skip normal dispatch),
 * 0 to let normal dispatch proceed.
 * ---------------------------------------------------------------------- */

typedef int (*client_batch_handler_fn)(struct MsgBuf *msgbuf_p,
				       struct Client *client_p,
				       struct Client *from);
extern client_batch_handler_fn client_batch_handler;

/* -------------------------------------------------------------------------
 * Function declarations
 * ---------------------------------------------------------------------- */

void   parse(struct Client *client_p, char *pbuffer, char *bufend);
void   handle_encap(struct MsgBuf *msgbuf_p, struct Client *client_p,
		    struct Client *source_p, const char *command,
		    int parc, const char *parv[]);
void   clear_hash_parse(void);
void   mod_add_cmd(struct Message *msg);
void   mod_del_cmd(struct Message *msg);
char  *reconstruct_parv(int parc, const char *parv[]);

/* -------------------------------------------------------------------------
 * Standard message handler stubs
 * ---------------------------------------------------------------------- */

/* Sent to a handler slot that requires IRC operator privilege. */
void m_not_oper(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

/* Sent when a command is only valid after full registration. */
void m_unregistered(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

/* Sent when a command is only valid before registration. */
void m_registered(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

/* No-op stub (used to silently discard a command). */
void m_ignore(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

#endif /* OPHION_PARSE_H */
