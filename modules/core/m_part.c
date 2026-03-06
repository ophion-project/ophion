/*
 *  ircd-ratbox: A slightly useful ircd.
 *  m_part.c: Parts a user from a channel.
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
 *  $Id: m_part.c 98 2005-09-11 03:37:47Z nenolod $
 */

#include "stdinc.h"
#include "channel.h"
#include "client.h"
#include "hash.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "send.h"
#include "s_serv.h"
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "s_conf.h"
#include "packet.h"
#include "inline/stringops.h"
#include "hook.h"
#include "s_newconf.h"
#include "chmode.h"

static const char part_desc[] = "Provides the PART command to leave a channel";

static int h_channel_part;

static void m_part(struct MsgBuf *, struct Client *, struct Client *, int, const char **);

struct Message part_msgtab = {
	"PART", 0, 0, 0, 0,
	{mg_unreg, {m_part, 2}, {m_part, 2}, mg_ignore, mg_ignore, {m_part, 2}}
};

mapi_clist_av1 part_clist[] = { &part_msgtab, NULL };

mapi_hlist_av1 part_hlist[] = {
	{ "channel_part", &h_channel_part },
	{ NULL, NULL }
};

DECLARE_MODULE_AV2(part, NULL, NULL, part_clist, part_hlist, NULL, NULL, NULL, part_desc);

/* ---------------------------------------------------------------------------
 * Forward declarations
 * --------------------------------------------------------------------------- */

static void part_one_client(struct Client *restrict client_p,
                             struct Client *restrict source_p,
                             char *restrict name,
                             const char *reason);
static bool can_send_part(struct Client *restrict source_p,
                           struct Channel *restrict chptr,
                           struct membership *restrict msptr);
static bool do_message_hook(struct Client *restrict source_p,
                             struct Channel *restrict chptr,
                             const char **reason);

/* ---------------------------------------------------------------------------
 * m_part — PART command dispatcher
 *   parv[1] = comma-separated channel list
 *   parv[2] = optional part reason
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
m_part(struct MsgBuf *msgbuf_p, struct Client *client_p, struct Client *source_p,
       int parc, const char *parv[])
{
	(void)msgbuf_p;

	char reason[REASONLEN + 1];
	reason[0] = '\0';

	if(parc > 2)
		op_strlcpy(reason, parv[2], sizeof(reason));

	/* End the flood grace period on the first user-initiated PART. */
	if(__builtin_expect(MyClient(source_p) && !IsFloodDone(source_p), 0))
		flood_endgrace(source_p);

	char *p;
	char *s    = LOCAL_COPY(parv[1]);
	char *name = op_strtok_r(s, ",", &p);

	while(name != NULL)
	{
		part_one_client(client_p, source_p, name, reason);
		name = op_strtok_r(NULL, ",", &p);
	}
}

/* ---------------------------------------------------------------------------
 * part_one_client — part a single channel
 * --------------------------------------------------------------------------- */

static void __attribute__((hot))
part_one_client(struct Client *restrict client_p,
                struct Client *restrict source_p,
                char *restrict name,
                const char *reason)
{
	struct Channel    *chptr = find_channel(name);
	if(__builtin_expect(chptr == NULL, 0))
	{
		sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
		                   form_str(ERR_NOSUCHCHANNEL), name);
		return;
	}

	struct membership *msptr = find_channel_membership(chptr, source_p);
	if(__builtin_expect(msptr == NULL, 0))
	{
		sendto_one_numeric(source_p, ERR_NOTONCHANNEL,
		                   form_str(ERR_NOTONCHANNEL), name);
		return;
	}

	if(MyConnect(source_p) && !IsOperGeneral(source_p) && !IsExemptSpambot(source_p))
		check_spambot_warning(source_p, NULL);

	const char *const chname = chptr->chname;

	/*
	 * Auditorium mode (+x): non-ops parting are only visible to chanops,
	 * since the general membership does not know they are present.
	 */
	const int audience =
		(chmode_flags['x'] && (chptr->mode.mode & chmode_flags['x']) &&
		 !is_chanop_voiced(msptr))
		? ONLY_CHANOPS
		: ALL_MEMBERS;

	const bool with_reason = !EmptyString(reason) &&
	                         (!MyConnect(source_p) ||
	                          (can_send_part(source_p, chptr, msptr) &&
	                           do_message_hook(source_p, chptr, &reason)));

	if(with_reason)
	{
		sendto_server(client_p, chptr, CAP_TS6, NOCAPS,
		              ":%s PART %s :%s", use_id(source_p), chname, reason);
		sendto_channel_local(source_p, audience, chptr,
		                     ":%s!%s@%s PART %s :%s",
		                     source_p->name, source_p->username,
		                     source_p->host, chname, reason);
	}
	else
	{
		sendto_server(client_p, chptr, CAP_TS6, NOCAPS,
		              ":%s PART %s", use_id(source_p), chname);
		sendto_channel_local(source_p, audience, chptr,
		                     ":%s!%s@%s PART %s",
		                     source_p->name, source_p->username,
		                     source_p->host, chname);
	}

	hook_data_channel_activity hook_info;
	hook_info.client = source_p;
	hook_info.chptr  = chptr;
	hook_info.key    = NULL;
	call_hook(h_channel_part, &hook_info);

	remove_user_from_channel(msptr);
}

/* ---------------------------------------------------------------------------
 * can_send_part — check whether a part reason is permitted
 *
 * Chanops bypass anti_spam_exit_message_time so they can always attach a
 * reason.  Regular users must wait out the configured grace period.
 * --------------------------------------------------------------------------- */

static bool
can_send_part(struct Client *restrict source_p,
              struct Channel *restrict chptr,
              struct membership *restrict msptr)
{
	if(!can_send(chptr, source_p, msptr))
		return false;
	if(is_chanop(msptr))
		return true;
	return (source_p->localClient->firsttime +
	        ConfigFileEntry.anti_spam_exit_message_time) < op_current_time();
}

/* ---------------------------------------------------------------------------
 * do_message_hook — run the channel message hook on a part reason
 *
 * Returns true if the reason survives the hook and is non-empty.
 * The *reason pointer is updated if the hook modifies the text.
 * --------------------------------------------------------------------------- */

static bool
do_message_hook(struct Client *restrict source_p,
                struct Channel *restrict chptr,
                const char **reason)
{
	hook_data_privmsg_channel hdata;

	hdata.msgtype  = MESSAGE_TYPE_PART;
	hdata.source_p = source_p;
	hdata.chptr    = chptr;
	hdata.text     = *reason;
	hdata.approved = 0;

	call_hook(h_privmsg_channel, &hdata);

	*reason = hdata.text;

	return (hdata.approved == 0 && !EmptyString(*reason));
}
