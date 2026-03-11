/*
 * modules/m_namesx.c
 * Copyright (c) 2026 ophion development team
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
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

/*
 * NAMESX — legacy multi-prefix NAMES support via PROTOCTL or direct command.
 *
 * Pre-IRCv3 clients (e.g. mIRC with the IRCX plugin) use:
 *
 *   PROTOCTL NAMESX
 *
 * to request all applicable status prefixes per user in RPL_NAMREPLY,
 * rather than only the highest-ranking prefix.  This is the behavioural
 * equivalent of the modern IRCv3 "multi-prefix" capability.
 *
 * Some clients send NAMESX directly as a command:
 *
 *   NAMESX [#channel]
 *
 * This enables multi-prefix for the session and optionally sends a fresh
 * NAMES reply for the given channel.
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
#include "channel.h"
#include "hash.h"
#include "numeric.h"
#include "send.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "supported.h"

static const char namesx_desc[] =
	"Provides PROTOCTL NAMESX and NAMESX command — legacy multi-prefix NAMES support";

static void m_protoctl(struct MsgBuf *, struct Client *, struct Client *,
		       int, const char **);
static void m_namesx(struct MsgBuf *, struct Client *, struct Client *,
		     int, const char **);

struct Message protoctl_msgtab = {
	"PROTOCTL", 0, 0, 0, 0,
	{mg_unreg, {m_protoctl, 0}, mg_ignore, mg_ignore, mg_ignore, {m_protoctl, 0}}
};

/* NAMESX as a standalone command — enables multi-prefix for this session and
 * optionally returns a fresh NAMES reply for the given channel. */
struct Message namesx_msgtab = {
	"NAMESX", 0, 0, 0, 0,
	{mg_unreg, {m_namesx, 0}, mg_ignore, mg_ignore, mg_ignore, {m_namesx, 0}}
};

mapi_clist_av1 namesx_clist[] = { &protoctl_msgtab, &namesx_msgtab, NULL };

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

/*
 * m_namesx - handle NAMESX [#channel]
 *
 * Enables multi-prefix NAMES for this session (equivalent to PROTOCTL NAMESX)
 * and, if a channel name is provided, sends a fresh RPL_NAMREPLY for it.
 */
static void
m_namesx(struct MsgBuf *msgbuf_p, struct Client *client_p,
	 struct Client *source_p, int parc, const char **parv)
{
	SetNAMESX(source_p);

	if (parc > 1 && !EmptyString(parv[1])) {
		struct Channel *chptr = find_channel(parv[1]);
		if (chptr != NULL)
			channel_member_names(chptr, source_p, 1);
		else
			sendto_one(source_p, form_str(RPL_ENDOFNAMES),
			           me.name, source_p->name, parv[1]);
	}
}
