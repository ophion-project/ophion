/*
 * ophion: an advanced internet relay chat daemon.
 * m_ircx_base.c: core IRCX capability negotiation and base command handling.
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
#include "capability.h"
#include "client.h"
#include "match.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "monitor.h"
#include "numeric.h"
#include "s_conf.h"
#include "s_serv.h"
#include "send.h"
#include "supported.h"

static const char ircx_base_desc[] = "Provides core IRCX capabilities";

static unsigned int CAP_IRCX;
static unsigned int ircx_client_caps;	/* cached client caps to auto-enable */

/* IRCX draft ISUPPORT limits: codepage/language selection not implemented */
static int ircx_maxcodepage = 0;
static int ircx_maxlanguage = 0;

static int ircx_base_init(void);
static void ircx_base_deinit(void);

mapi_cap_list_av2 ircx_base_cap_list[] = {
	{ MAPI_CAP_SERVER, "IRCX", NULL, &CAP_IRCX },
	{ 0, NULL, NULL, NULL }
};

static void m_ircx(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[]);

struct Message ircx_msgtab = {
	"IRCX", 0, 0, 0, 0,
	{{m_ircx, 0}, {m_ircx, 0}, mg_ignore, mg_ignore, mg_ignore, mg_ignore}
};

struct Message isircx_msgtab = {
	"ISIRCX", 0, 0, 0, 0,
	{mg_unreg, {m_ircx, 0}, mg_ignore, mg_ignore, mg_ignore, {m_ircx, 0}}
};

mapi_clist_av1 ircx_base_clist[] = { &ircx_msgtab, &isircx_msgtab, NULL };

DECLARE_MODULE_AV2(ircx_base, ircx_base_init, ircx_base_deinit, ircx_base_clist, NULL, NULL, ircx_base_cap_list, NULL, ircx_base_desc);

static int
ircx_base_init(void)
{
	add_isupport("IRCX", isupport_string, "");
	add_isupport("MAXCODEPAGE", isupport_intptr, &ircx_maxcodepage);
	add_isupport("MAXLANGUAGE", isupport_intptr, &ircx_maxlanguage);

	capability_require(serv_capindex, "IRCX");

	/* cache the client capability bits that IRCX auto-enables */
	ircx_client_caps = 0;
	ircx_client_caps |= capability_get(cli_capindex, "ophion/prop-notify", NULL);

	/* enable %# (registered/persistent) channel prefix per IRCX spec */
	extern unsigned int CharAttrs[];
	CharAttrs[(unsigned char)'%'] |= CHANPFX_C;
	chantypes_update();

	return 0;
}

static void
ircx_base_deinit(void)
{
	delete_isupport("IRCX");
	delete_isupport("MAXCODEPAGE");
	delete_isupport("MAXLANGUAGE");

	/* remove %# channel prefix */
	extern unsigned int CharAttrs[];
	CharAttrs[(unsigned char)'%'] &= ~CHANPFX_C;
	chantypes_update();
}

static void
m_ircx(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[])
{
	/*
	 * Auto-enable IRCX-related client capabilities (e.g. prop-notify)
	 * when a client sends IRCX.  This ensures legacy IRCX clients like
	 * mIRC receive property change notifications without needing to
	 * negotiate capabilities via CAP REQ.
	 */
	if (MyClient(source_p) && ircx_client_caps)
		source_p->localClient->caps |= ircx_client_caps;

	/* mark client as IRCX-aware (enables UTF-8 nicks, %# channels, etc.) */
	SetIRCX(source_p);

	/* IRCX clients implicitly want NAMESX multi-prefix behaviour: the IRCX
	 * channel-access model expects all active prefixes to be visible. */
	SetNAMESX(source_p);

	sendto_one_numeric(client_p, RPL_IRCX, form_str(RPL_IRCX));
}
