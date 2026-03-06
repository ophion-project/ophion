/*  modules/m_encap.c
 *  Copyright (C) 2003-2005 ircd-ratbox development team
 *  Copyright (C) 2003 Lee Hardy <lee@leeh.co.uk>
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
#include "send.h"
#include "channel.h"
#include "client.h"
#include "defaults.h"
#include "ircd.h"
#include "numeric.h"
#include "s_serv.h"
#include "hash.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"

static const char encap_desc[] = "Provides the TS6 ENCAP routing facility";

static void ms_encap(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message encap_msgtab = {
	"ENCAP", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, {ms_encap, 3}, {ms_encap, 3}, mg_ignore, mg_ignore}
};

mapi_clist_av1 encap_clist[] = { &encap_msgtab, NULL };

DECLARE_MODULE_AV2(encap, NULL, NULL, encap_clist, NULL, NULL, NULL, NULL, encap_desc);

/*
 * ms_encap
 *
 * parv[1] - destination server mask
 * parv[2] - subcommand
 * parv[3..parc-1] - subcommand parameters
 *
 * Reassembles the ENCAP argument list and routes it to matching servers.
 * If the destination mask matches this server, the subcommand is also
 * dispatched locally.
 */
static void
ms_encap(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	char buf[BUFSIZE];
	char *pos = buf;
	int remaining = (int)sizeof(buf);
	int written;

	for (int i = 1; i < parc - 1; i++)
	{
		written = snprintf(pos, (size_t)remaining, "%s ", parv[i]);
		if (written < 0 || written >= remaining)
			return;
		pos += written;
		remaining -= written;
	}

	if (parc == 3)
		snprintf(pos, (size_t)remaining, "%s", parv[2]);
	else
		snprintf(pos, (size_t)remaining, ":%s", parv[parc - 1]);

	buf[sizeof(buf) - 1] = '\0';

	sendto_match_servs(source_p, parv[1], CAP_ENCAP, NOCAPS, "ENCAP %s", buf);

	if (match(parv[1], me.name))
		handle_encap(msgbuf_p, client_p, source_p, parv[2], parc - 2, parv + 2);
}
