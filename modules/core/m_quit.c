/*
 *  ircd-ratbox: A slightly useful ircd.
 *  m_quit.c: Makes a user quit from IRC.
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
 *
 *  $Id: m_quit.c 1333 2006-05-14 13:47:33Z jilles $
 */

#include "stdinc.h"
#include "client.h"
#include "ircd.h"
#include "numeric.h"
#include "s_serv.h"
#include "send.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "s_conf.h"
#include "inline/stringops.h"
#include "s_newconf.h"

static const char quit_desc[] =
	"Provides the QUIT command to allow a user to leave the network";

static void m_quit(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
static void ms_quit(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

static int h_client_quit;

struct Message quit_msgtab = {
	"QUIT", 0, 0, 0, 0,
	{{m_quit, 0}, {m_quit, 0}, {ms_quit, 0}, mg_ignore, mg_ignore, {m_quit, 0}}
};

mapi_clist_av1 quit_clist[] = { &quit_msgtab, NULL };

mapi_hlist_av1 quit_hlist[] = {
	{ "client_quit", &h_client_quit },
	{ NULL, NULL }
};

DECLARE_MODULE_AV2(quit, NULL, NULL, quit_clist, quit_hlist, NULL, NULL, NULL, quit_desc);

/* ---------------------------------------------------------------------------
 * m_quit — local client (or service) QUIT
 *   parv[1] = optional quit message
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
m_quit(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
       int parc, const char *parv[])
{
	(void)msgbuf_p;

	/* Make a writable local copy; fall back to the client name if no reason.
	 * Split so each branch uses the correct strnlen bound for its source. */
	char *comment_copy;
	if (parc > 1 && parv[1]) {
		comment_copy = LOCAL_COPY(parv[1]);
	} else {
		size_t _nl = strnlen(client_p->name, NAMELEN);
		comment_copy = alloca(_nl + 1);
		memcpy(comment_copy, client_p->name, _nl);
		comment_copy[_nl] = '\0';
	}

	source_p->flags |= FLAGS_NORMALEX;

	/* Clamp to REASONLEN before any further processing. */
	if(__builtin_expect(strlen(comment_copy) > (size_t)REASONLEN, 0))
		comment_copy[REASONLEN] = '\0';

	strip_colour(comment_copy);

	const char *comment = comment_copy;

	hook_data_client_quit hdata;
	hdata.client      = client_p;
	hdata.reason      = comment;
	hdata.orig_reason = comment;
	call_hook(h_client_quit, &hdata);
	comment = hdata.reason;

	/*
	 * Prepend "Quit: " only when:
	 *   - client_exit is enabled, AND
	 *   - no hook replaced the reason (i.e. reason == orig_reason), AND
	 *   - the reason string is non-empty.
	 * This avoids double-prefixing reasons injected by modules.
	 */
	char reason[REASONLEN + 1];
	if(ConfigFileEntry.client_exit &&
	   hdata.reason == hdata.orig_reason &&
	   comment[0] != '\0')
	{
		snprintf(reason, sizeof(reason), "Quit: %s", comment);
		comment = reason;
	}

	/*
	 * Suppress the reason if:
	 *   - the comment is NULL, OR
	 *   - the user is not an oper AND the reason is unmodified AND the
	 *     anti-spam exit message timer has not yet expired.
	 */
	if(comment == NULL ||
	   (!IsOperGeneral(source_p) &&
	    hdata.reason == hdata.orig_reason &&
	    (source_p->localClient->firsttime +
	     ConfigFileEntry.anti_spam_exit_message_time) > op_current_time()))
	{
		exit_client(client_p, source_p, source_p, "Client Quit");
		return;
	}

	exit_client(client_p, source_p, source_p, comment);
}

/* ---------------------------------------------------------------------------
 * ms_quit — server-to-server QUIT propagation
 *   parv[1] = quit message
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
ms_quit(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
        int parc, const char *parv[])
{
	(void)msgbuf_p;

	char *comment;
	if (parc > 1 && parv[1]) {
		comment = LOCAL_COPY(parv[1]);
	} else {
		size_t _nl = strnlen(client_p->name, NAMELEN);
		comment = alloca(_nl + 1);
		memcpy(comment, client_p->name, _nl);
		comment[_nl] = '\0';
	}

	source_p->flags |= FLAGS_NORMALEX;

	if(__builtin_expect(strlen(comment) > (size_t)REASONLEN, 0))
		comment[REASONLEN] = '\0';

	exit_client(client_p, source_p, source_p, comment);
}
