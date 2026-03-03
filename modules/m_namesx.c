/*
 * ophion: an advanced internet relay chat daemon.
 * m_namesx.c: PROTOCTL NAMESX legacy multi-prefix NAMES support.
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
 * NAMESX — legacy multi-prefix NAMES support via PROTOCTL.
 *
 * Pre-IRCv3 clients (e.g. mIRC with the IRCX plugin) use:
 *
 *   PROTOCTL NAMESX
 *
 * to request all applicable status prefixes per user in RPL_NAMREPLY,
 * rather than only the highest-ranking prefix.  This is the behavioural
 * equivalent of the modern IRCv3 "multi-prefix" capability.
 *
 * IRCX behaviour modification:
 *   Clients that have also negotiated IRCX (sent the IRCX command) have
 *   NAMESX enabled automatically (see m_ircx_base.c), so they receive all
 *   active status prefixes in RPL_NAMREPLY without a separate PROTOCTL.
 *   Prefixes are shown using the standard characters:
 *
 *     '.' — channel host / owner   (CHFL_OWNER)
 *     '@' — channel operator       (CHFL_CHANOP)
 *     '+' — voiced member          (CHFL_VOICE)
 *
 * Advertised via 005 ISUPPORT as "NAMESX" so that legacy clients can
 * discover support without probing.
 */

#include "stdinc.h"
#include "client.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "supported.h"

static const char namesx_desc[] =
	"Provides PROTOCTL NAMESX — legacy multi-prefix NAMES support";

static void m_protoctl(struct MsgBuf *, struct Client *, struct Client *,
		       int, const char **);

struct Message protoctl_msgtab = {
	"PROTOCTL", 0, 0, 0, 0,
	{mg_unreg, {m_protoctl, 0}, mg_ignore, mg_ignore, mg_ignore, {m_protoctl, 0}}
};

mapi_clist_av1 namesx_clist[] = { &protoctl_msgtab, NULL };

static int  namesx_modinit(void);
static void namesx_moddeinit(void);

DECLARE_MODULE_AV2(namesx, namesx_modinit, namesx_moddeinit,
		   namesx_clist, NULL, NULL, NULL, NULL, namesx_desc);

static int
namesx_modinit(void)
{
	add_isupport("NAMESX", isupport_string, "");
	return 0;
}

static void
namesx_moddeinit(void)
{
	delete_isupport("NAMESX");
}

/*
 * m_protoctl - handle PROTOCTL token [token ...]
 *
 * Scans the parameter list for known tokens and enables the corresponding
 * per-client feature flags.  Unknown tokens are silently ignored per the
 * PROTOCTL convention.
 *
 * Currently handled tokens:
 *   NAMESX — enable multi-prefix in RPL_NAMREPLY (FLAGS_NAMESX)
 */
static void
m_protoctl(struct MsgBuf *msgbuf_p, struct Client *client_p,
	   struct Client *source_p, int parc, const char **parv)
{
	for (int i = 1; i < parc; i++) {
		if (irccmp(parv[i], "NAMESX") == 0)
			SetNAMESX(source_p);
	}
}
