/*
 *  ircd-ratbox: A slightly useful ircd.
 *  m_kick.c: Kicks a user from a channel.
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
 *  $Id: m_kick.c 258 2005-09-21 23:57:17Z nenolod $
 */

#include "stdinc.h"
#include "channel.h"
#include "client.h"
#include "match.h"
#include "ircd.h"
#include "numeric.h"
#include "send.h"
#include "msg.h"
#include "modules.h"
#include "parse.h"
#include "hash.h"
#include "packet.h"
#include "s_serv.h"
#include "hook.h"
#include "s_conf.h"
#include "flood.h"

static const char kick_desc[] = "Provides the KICK command to remove a user from a channel";

static void m_kick(struct MsgBuf *, struct Client *, struct Client *, int, const char **);
#define mg_kick { m_kick, 3 }

struct Message kick_msgtab = {
	"KICK", 0, 0, 0, 0,
	{mg_unreg, mg_kick, mg_kick, mg_kick, mg_ignore, mg_kick}
};

mapi_clist_av1 kick_clist[] = { &kick_msgtab, NULL };

DECLARE_MODULE_AV2(kick, NULL, NULL, kick_clist, NULL, NULL, NULL, NULL, kick_desc);

/*
 * m_kick
 *      parv[1] = channel
 *      parv[2] = client to kick (comma-separated list)
 *      parv[3] = kick comment
 */
static void __attribute__((hot))
m_kick(struct MsgBuf *msgbuf_p, struct Client *restrict client_p,
       struct Client *restrict source_p, int parc, const char *parv[])
{
	if (__builtin_expect(MyClient(source_p) && !IsFloodDone(source_p), 0))
		flood_endgrace(source_p);

	/* Strip a leading comma-separated extra channel (we only handle one). */
	static char channame[CHANNELLEN + 1];
	op_strlcpy(channame, parv[1], sizeof(channame));
	{
		char *comma = strchr(channame, ',');
		if (comma != NULL)
			*comma = '\0';
	}

	const char *const name = channame;

	struct Channel *const chptr = find_channel(name);
	if (__builtin_expect(chptr == NULL, 0)) {
		sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
		                   form_str(ERR_NOSUCHCHANNEL), name);
		return;
	}

	if (!IsServer(source_p)) {
		struct membership *const src_msptr =
			find_channel_membership(chptr, source_p);

		if (__builtin_expect(src_msptr == NULL && MyConnect(source_p), 0)) {
			sendto_one_numeric(source_p, ERR_NOTONCHANNEL,
			                   form_str(ERR_NOTONCHANNEL), name);
			return;
		}

		if (get_channel_access(source_p, chptr, src_msptr, MODE_ADD, NULL) < CHFL_CHANOP) {
			if (MyConnect(source_p)) {
				sendto_one(source_p, form_str(ERR_CHANOPRIVSNEEDED),
				           me.name, source_p->name, name);
				return;
			}
			/* For remote non-ops, only suppress if TS > 0. */
			if (chptr->channelts == 0) {
				sendto_one(source_p, form_str(ERR_CHANOPRIVSNEEDED),
				           get_id(&me, source_p),
				           get_id(source_p, source_p), name);
				return;
			}
		}
	}

	/*
	 * Iterate the comma-separated target list in parv[2].
	 * Local clients are capped at max_mode_params; remote/server sources
	 * are trusted and uncapped.
	 */
	static char targets_buf[BUFSIZE];
	op_strlcpy(targets_buf, parv[2], sizeof(targets_buf));

	const int max_kicks = MyClient(source_p)
		? ConfigFileEntry.max_mode_params : INT_MAX;
	int kick_count = 0;
	char *target_ptr = targets_buf;
	char *target_tok;

	while ((target_tok = op_strtok_r(target_ptr, ",", &target_ptr)) != NULL) {
		if (__builtin_expect(kick_count >= max_kicks, 0))
			break;
		kick_count++;

		if (__builtin_expect(MyClient(source_p) &&
		                     check_kick_flood(source_p, chptr), 0))
			break;

		const char *const user = target_tok;
		int chasing = 0;
		struct Client *who = find_chasing(source_p, user, &chasing);
		if (who == NULL)
			continue;

		struct membership *const msptr =
			find_channel_membership(chptr, who);
		if (msptr == NULL) {
			if (MyClient(source_p))
				sendto_one_numeric(source_p, ERR_USERNOTINCHANNEL,
				                   form_str(ERR_USERNOTINCHANNEL),
				                   user, name);
			continue;
		}

		if (__builtin_expect(MyClient(source_p) && IsService(who), 0)) {
			sendto_one(source_p, form_str(ERR_ISCHANSERVICE),
			           me.name, source_p->name, who->name,
			           chptr->chname);
			continue;
		}

		/*
		 * Oper kick protection: when enabled, non-opers cannot kick
		 * IRC operators or admins from any channel.  Applies to all
		 * sources (including services).  Remote sources are silently
		 * rejected; local sources receive an error reply.
		 */
		if (!IsServer(source_p) &&
		    ConfigFileEntry.oper_kick_protection &&
		    (IsOper(who) || IsAdmin(who)) &&
		    !(IsOper(source_p) || IsAdmin(source_p))) {
			if (MyClient(source_p))
				sendto_one_numeric(source_p, ERR_ISCHANSERVICE,
				    "%s %s :IRC operators cannot be kicked from channels.",
				    who->name, chptr->chname);
			sendto_realops_snomask(SNO_GENERAL, L_NETWIDE,
			    "%s attempted to kick oper %s from %s (blocked: oper_kick_protection)",
			    source_p->name, who->name, chptr->chname);
			continue;
		}

		if (MyClient(source_p)) {
			hook_data_channel_approval hookdata = {
				.client   = source_p,
				.chptr    = chptr,
				.msptr    = msptr,
				.target   = who,
				.approved = 1,
				.dir      = MODE_ADD,
			};
			call_hook(h_can_kick, &hookdata);
			if (!hookdata.approved)
				continue;
		}

		const char *const raw_comment =
			EmptyString(parv[3]) ? who->name : parv[3];
		char *comment = LOCAL_COPY(raw_comment);
		if (strlen(comment) > (size_t)REASONLEN)
			comment[REASONLEN] = '\0';

		const char *const chname = chptr->chname;
		const char *const who_name = who->name;

		if (IsServer(source_p))
			sendto_channel_local(source_p, ALL_MEMBERS, chptr,
			    ":%s KICK %s %s :%s",
			    source_p->name, name, who_name, comment);
		else
			sendto_channel_local(source_p, ALL_MEMBERS, chptr,
			    ":%s!%s@%s KICK %s %s :%s",
			    source_p->name, source_p->username,
			    source_p->host, name, who_name, comment);

		sendto_server(client_p, chptr, CAP_TS6, NOCAPS,
		              ":%s KICK %s %s :%s",
		              use_id(source_p), chname, use_id(who), comment);

		remove_user_from_channel(msptr);
	}
}
