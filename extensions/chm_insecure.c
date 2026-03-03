/*
 * ophion: an advanced internet relay chat daemon.
 * chm_insecure.c: channel mode +U that allows non-SSL users to join.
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

static const char chm_insecure_desc[] =
	"Adds channel mode +U that allows non-SSL users to join a channel, "
	"disallowing them by default";

static void h_can_join(hook_data_channel *);

mapi_hfn_list_av1 sslonly_hfnlist[] = {
	{ "can_join", (hookfn) h_can_join, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

static unsigned int mymode;

static int
_modinit(void)
{
	mymode = cflag_add('U', chm_simple);
	if (mymode == 0)
		return -1;
	return 0;
}

static void
_moddeinit(void)
{
	cflag_orphan('U');
}

DECLARE_MODULE_AV2(chm_insecure, _modinit, _moddeinit, NULL, NULL, sslonly_hfnlist, NULL, NULL, chm_insecure_desc);

static void
h_can_join(hook_data_channel *data)
{
	struct Client *source_p = data->client;
	struct Channel *chptr = data->chptr;

	if (!(chptr->mode.mode & mymode) && !IsSSLClient(source_p))
	{
		/* XXX This is equal to ERR_THROTTLE */
		sendto_one_numeric(source_p, 480,
			"%s :Cannot join channel (-U) - SSL/TLS required",
			chptr->chname);
		data->approved = ERR_CUSTOM;
	}
}
