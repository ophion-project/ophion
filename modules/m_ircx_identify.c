/*
 * ophion: an advanced internet relay chat daemon.
 * m_ircx_identify.c: IRCX IDENTIFY command for channel key-based access.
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
 * IRCX IDENTIFY command for channel key-based access.
 *
 * IDENTIFY #channel <key>
 *
 * Checks the provided key against channel properties:
 *   OWNERKEY           -> grants +q (channel owner)
 *   HOSTKEY/OPKEY      -> grants +o (channel operator)
 *   MEMBERKEY (+k key) -> grants +v (voice)
 *
 * The user must be a member of the channel. This allows users to
 * authenticate to a channel after joining, rather than only at join time.
 */

#include "stdinc.h"
#include "channel.h"
#include "client.h"
#include "hash.h"
#include "msg.h"
#include "modules.h"
#include "numeric.h"
#include "parse.h"
#include "s_conf.h"
#include "s_serv.h"
#include "send.h"
#include "propertyset.h"

static const char ircx_identify_desc[] =
	"Provides IDENTIFY command for channel key-based access elevation";

static void m_identify(struct MsgBuf *, struct Client *, struct Client *,
	int, const char **);

struct Message identify_msgtab = {
	"IDENTIFY", 0, 0, 0, 0,
	{mg_unreg, {m_identify, 3}, mg_ignore, mg_ignore, mg_ignore, {m_identify, 3}}
};

mapi_clist_av1 ircx_identify_clist[] = { &identify_msgtab, NULL };

DECLARE_MODULE_AV2(ircx_identify, NULL, NULL,
	ircx_identify_clist, NULL, NULL, NULL, NULL, ircx_identify_desc);

/*
 * m_identify - IDENTIFY #channel <key>
 *
 * parv[1] = channel name
 * parv[2] = key
 */
static void
m_identify(struct MsgBuf *msgbuf_p, struct Client *client_p,
	struct Client *source_p, int parc, const char *parv[])
{
	if (!IsChanPrefix(parv[1][0]))
	{
		sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
			form_str(ERR_NOSUCHCHANNEL), parv[1]);
		return;
	}

	struct Channel *chptr = find_channel(parv[1]);
	if (chptr == NULL)
	{
		sendto_one_numeric(source_p, ERR_NOSUCHCHANNEL,
			form_str(ERR_NOSUCHCHANNEL), parv[1]);
		return;
	}

	struct membership *msptr = find_channel_membership(chptr, source_p);
	if (msptr == NULL)
	{
		sendto_one_numeric(source_p, ERR_NOTONCHANNEL,
			form_str(ERR_NOTONCHANNEL), chptr->chname);
		return;
	}

	const char *key = parv[2];

	/* Check OWNERKEY -> +q */
	struct Property *prop = propertyset_find(&chptr->prop_list, "OWNERKEY");

	if (prop != NULL && !op_strcasecmp(prop->value, key))
	{
		if (is_admin(msptr))
		{
			sendto_one_notice(source_p,
				":You are already a channel owner on %s",
				chptr->chname);
			return;
		}

		const char *mode_args[] = {"+q", source_p->name};
		set_channel_mode(source_p, &me, chptr, NULL, 2, mode_args);

		sendto_one_notice(source_p,
			":IDENTIFY successful - owner access granted on %s",
			chptr->chname);
		return;
	}

	/* Check HOSTKEY/OPKEY -> +o */
	prop = propertyset_find(&chptr->prop_list, "HOSTKEY");
	if (prop == NULL)
		prop = propertyset_find(&chptr->prop_list, "OPKEY");

	if (prop != NULL && !op_strcasecmp(prop->value, key))
	{
		if (is_chanop(msptr))
		{
			sendto_one_notice(source_p,
				":You are already a channel operator on %s",
				chptr->chname);
			return;
		}

		const char *mode_args[] = {"+o", source_p->name};
		set_channel_mode(source_p, &me, chptr, NULL, 2, mode_args);

		sendto_one_notice(source_p,
			":IDENTIFY successful - operator access granted on %s",
			chptr->chname);
		return;
	}

	/* Check MEMBERKEY / +k channel key -> +v */
	if (*chptr->mode.key && !op_strcasecmp(chptr->mode.key, key))
	{
		if (is_voiced(msptr))
		{
			sendto_one_notice(source_p,
				":You are already voiced on %s",
				chptr->chname);
			return;
		}

		const char *mode_args[] = {"+v", source_p->name};
		set_channel_mode(source_p, &me, chptr, NULL, 2, mode_args);

		sendto_one_notice(source_p,
			":IDENTIFY successful - voice access granted on %s",
			chptr->chname);
		return;
	}

	/* No match */
	sendto_one_notice(source_p,
		":IDENTIFY failed - incorrect key for %s",
		chptr->chname);
}
