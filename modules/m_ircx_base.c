/*
 * modules/m_ircx_base.c
 * Copyright (c) 2020 Ariadne Conill <ariadne@dereferenced.org>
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
static void hook_oper_up(void *);

mapi_cap_list_av2 ircx_base_cap_list[] = {
	{ MAPI_CAP_SERVER, "IRCX", NULL, &CAP_IRCX },
	{ 0, NULL, NULL, NULL }
};

mapi_hfn_list_av1 ircx_base_hfnlist[] = {
	{ "umode_changed", (hookfn) hook_oper_up, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

static void m_ircx(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p, int parc, const char *parv[]);

struct Message ircx_msgtab = {
	"IRCX", 0, 0, 0, 0,
	/*
	 * UNREGISTERED  CLIENT     RCLIENT   SERVER    ENCAP
	 * OPER_HANDLER must NOT be mg_ignore: a client that authenticates as
	 * an IRC oper via SASL before completing registration will have its
	 * handler promoted to OPER_HANDLER by oper_up().  When mIRC then
	 * sends the IRCX command after seeing IRCX in 005, it must receive
	 * RPL_IRCX — not be silently ignored.
	 */
	{{m_ircx, 0}, {m_ircx, 0}, mg_ignore, mg_ignore, mg_ignore, {m_ircx, 0}}
};

struct Message isircx_msgtab = {
	"ISIRCX", 0, 0, 0, 0,
	{mg_unreg, {m_ircx, 0}, mg_ignore, mg_ignore, mg_ignore, {m_ircx, 0}}
};

mapi_clist_av1 ircx_base_clist[] = { &ircx_msgtab, &isircx_msgtab, NULL };

DECLARE_MODULE_AV2(ircx_base, ircx_base_init, ircx_base_deinit, ircx_base_clist, NULL, ircx_base_hfnlist, ircx_base_cap_list, NULL, ircx_base_desc);

/*
 * hook_oper_up — auto-activate IRCX mode when a local client gains oper status.
 *
 * A client that authenticates as an IRC oper via SASL during connection
 * registration has its handler promoted to OPER_HANDLER before it finishes
 * receiving the connection burst.  The client (e.g. mIRC) will send the
 * IRCX command after seeing IRCX in 005, but the ircx_msgtab fix above now
 * handles that path.  This hook covers the complementary case: opers who
 * were already in IRCX mode (SetIRCX was set from a prior IRCX command)
 * before opping up, or who op up mid-session.  Sending RPL_IRCX again is
 * harmless and signals to mIRC that it should enter/stay in IRCX mode.
 */
static void
hook_oper_up(void *vdata)
{
	hook_data_umode_changed *data = vdata;
	struct Client *source_p = data->client;

	/* Only fire for local clients that just gained oper status */
	if (!MyClient(source_p))
		return;
	if (!(source_p->umodes & UMODE_OPER))
		return;
	if (data->oldumodes & UMODE_OPER)
		return; /* already was oper — not a new oper-up */

	/*
	 * Activate IRCX mode flags and capabilities.  Save the pre-SetIRCX
	 * state so we can tell whether the client was already in IRCX mode
	 * (e.g. it sent the IRCX command before opping up, or this hook was
	 * called a second time due to introduce_client()'s synthetic
	 * umode_changed).  Only send RPL_IRCX if we are the first to activate
	 * IRCX mode; if the client already received RPL_IRCX (from a prior
	 * IRCX command or from an earlier hook invocation) there is no need
	 * to send it again — mIRC is already in IRCX mode.
	 */
	bool already_ircx = IsIRCX(source_p);
	SetIRCX(source_p);
	SetNAMESX(source_p);
	if (ircx_client_caps)
		source_p->localClient->caps |= ircx_client_caps;
	if (!already_ircx)
		sendto_one_numeric(source_p, RPL_IRCX, form_str(RPL_IRCX));
}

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
