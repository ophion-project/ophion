/*
 * ophion: an advanced internet relay chat daemon.
 * chm_nonotice.c: channel mode +T that blocks notices to the channel.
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
#include "s_conf.h"
#include "s_user.h"
#include "s_serv.h"
#include "numeric.h"
#include "chmode.h"
#include "messages.h"
#include "inline/stringops.h"

static const char chm_nonotice_desc[] =
	"Adds channel mode +T which blocks notices to the channel.";

static unsigned int mode_nonotice;

static void chm_nonotice_process(hook_data_privmsg_channel *);

mapi_hfn_list_av1 chm_nonotice_hfnlist[] = {
	{ "privmsg_channel", (hookfn) chm_nonotice_process, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

static void
chm_nonotice_process(hook_data_privmsg_channel *data)
{
	/* don't waste CPU if message is already blocked */
	if (data->approved || data->msgtype != MESSAGE_TYPE_NOTICE)
		return;

	/* block all notices except CTCPs; use chm_noctcp to block CTCPs */
	if ((data->chptr->mode.mode & mode_nonotice) && *data->text != '\001')
	{
		sendto_one_numeric(data->source_p, ERR_CANNOTSENDTOCHAN,
			form_str(ERR_CANNOTSENDTOCHAN), data->chptr->chname);
		data->approved = ERR_CANNOTSENDTOCHAN;
	}
}

static int
_modinit(void)
{
	mode_nonotice = cflag_add('T', chm_simple);
	if (mode_nonotice == 0)
		return -1;
	return 0;
}

static void
_moddeinit(void)
{
	cflag_orphan('T');
}

DECLARE_MODULE_AV2(chm_nonotice, _modinit, _moddeinit, NULL, NULL, chm_nonotice_hfnlist, NULL, NULL, chm_nonotice_desc);
