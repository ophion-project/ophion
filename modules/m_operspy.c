/*
 * modules/m_operspy.c
 *
 * ENCAP OPERSPY receiver: fires the operspy hook when a linked server
 * propagates an ENCAP OPERSPY notification.  Local operspy calls are
 * handled directly by report_operspy() in ircd/logger.c, which also
 * calls call_hook(h_operspy, ...) for local EVENT subscribers.
 *
 * This module ensures that EVENT_OPERSPY subscribers on remote servers
 * also see operspy actions performed anywhere in the network.
 */

#include "stdinc.h"
#include "client.h"
#include "hook.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"

static const char operspy_desc[] =
	"Receives remote ENCAP OPERSPY notifications and fires the operspy hook";

static void ms_operspy(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message operspy_msgtab = {
	"OPERSPY", 0, 0, 0, 0,
	{mg_ignore, mg_ignore, mg_ignore, mg_ignore, {ms_operspy, 2}, mg_ignore}
};

mapi_clist_av1 operspy_clist[] = { &operspy_msgtab, NULL };

DECLARE_MODULE_AV2(operspy, NULL, NULL, operspy_clist, NULL, NULL, NULL, NULL, operspy_desc);

/*
 * ms_operspy - ENCAP OPERSPY handler
 *   parv[1] = token (e.g. "WHOIS", "STATS", "ADMIN" etc.)
 *   parv[2] = arg (optional)
 *
 * Fires the h_operspy hook so local EVENT_OPERSPY subscribers see
 * operspy actions performed on remote servers.  Does NOT call
 * report_operspy() to avoid re-propagation and re-logging.
 */
static void
ms_operspy(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
	int parc, const char *parv[])
{
	if (!IsPerson(source_p))
		return;

	hook_cdata hdata;
	hdata.client = source_p;
	hdata.arg1 = parv[1];
	hdata.arg2 = parc > 2 ? parv[2] : NULL;
	call_hook(h_operspy, &hdata);
}
