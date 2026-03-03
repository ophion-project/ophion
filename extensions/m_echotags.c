/*
 * ophion: an advanced internet relay chat daemon.
 * m_echotags.c: test module that echoes message tags back to the sender.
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

#include "stdinc.h"
#include "modules.h"
#include "client.h"
#include "ircd.h"
#include "send.h"

static void m_echotags(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[]);

struct Message echotags_msgtab = {
	"ECHOTAGS", 0, 0, 0, 0,
	{ mg_ignore, {m_echotags, 0}, mg_ignore, mg_ignore, mg_ignore, {m_echotags, 0} }
};

mapi_clist_av1 echotags_clist[] = { &echotags_msgtab, NULL };

static const char echotags_desc[] = "A test module for tags";

DECLARE_MODULE_AV2(echotags, NULL, NULL, echotags_clist, NULL, NULL, NULL, NULL, echotags_desc);

static void
m_echotags(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	sendto_one_notice(source_p, ":*** You sent %zu tags.", msgbuf_p->n_tags);

	for (size_t i = 0; i < msgbuf_p->n_tags; i++)
	{
		struct MsgTag *tag = &msgbuf_p->tags[i];

		if (tag->value)
			sendto_one_notice(source_p, ":*** %zu: %s => %s", i, tag->key, tag->value);
		else
			sendto_one_notice(source_p, ":*** %zu: %s", i, tag->key);
	}
}
