/*
 * ophion: an advanced internet relay chat daemon.
 * chm_operpeace.c: channel mode +M which prohibits operators from being kicked.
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
#include "hook.h"
#include "client.h"
#include "ircd.h"
#include "send.h"
#include "hash.h"
#include "s_conf.h"
#include "s_user.h"
#include "s_serv.h"
#include "numeric.h"
#include "privilege.h"
#include "s_newconf.h"
#include "chmode.h"

static const char chm_operpeace_desc[] =
	"Adds channel mode +M which prohibits operators from being kicked";

static void hdl_can_kick(hook_data_channel_approval *);

mapi_hfn_list_av1 chm_operpeace_hfnlist[] = {
	{ "can_kick", (hookfn) hdl_can_kick, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

static unsigned int mymode;

static int
_modinit(void)
{
	mymode = cflag_add('M', chm_hidden);
	if (mymode == 0)
		return -1;
	return 0;
}

static void
_moddeinit(void)
{
	cflag_orphan('M');
}

DECLARE_MODULE_AV2(chm_operpeace, _modinit, _moddeinit, NULL, NULL, chm_operpeace_hfnlist, NULL, NULL, chm_operpeace_desc);

static void
hdl_can_kick(hook_data_channel_approval *data)
{
	struct Client *source_p = data->client;
	struct Client *who = data->target;
	struct Channel *chptr = data->chptr;

	if (IsOper(source_p))
		return;

	if ((chptr->mode.mode & mymode) && HasPrivilege(who, "mode:operpeace"))
	{
		sendto_realops_snomask(SNO_GENERAL, L_NETWIDE,
			"%s attempted to kick %s from %s (which is +M)",
			source_p->name, who->name, chptr->chname);
		sendto_one_numeric(source_p, ERR_ISCHANSERVICE,
			"%s %s :Cannot kick IRC operators from that channel.",
			who->name, chptr->chname);
		data->approved = 0;
	}
}
