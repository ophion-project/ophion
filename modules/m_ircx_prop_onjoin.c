/*
 * ophion: an advanced internet relay chat daemon.
 * m_ircx_prop_onjoin.c: Provides support for the ONJOIN channel property.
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
#include "msg.h"
#include "parse.h"
#include "modules.h"
#include "monitor.h"
#include "numeric.h"
#include "s_assert.h"
#include "s_conf.h"
#include "s_serv.h"
#include "send.h"
#include "supported.h"
#include "hash.h"
#include "propertyset.h"

static const char ircx_prop_onjoin_desc[] = "Provides support for the ONJOIN channel property";

static void h_prop_channel_join(void *);

mapi_hfn_list_av1 ircx_prop_onjoin_hfnlist[] = {
	{ "channel_join", (hookfn) h_prop_channel_join, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

DECLARE_MODULE_AV2(ircx_prop_onjoin, NULL, NULL, NULL, NULL, ircx_prop_onjoin_hfnlist, NULL, NULL, ircx_prop_onjoin_desc);

/* handle ONJOIN property: send the ONJOIN message to the joining client */
static void
h_prop_channel_join(void *vdata)
{
	hook_data_channel_activity *data = (hook_data_channel_activity *)vdata;
	struct Client *client_p = data->client;
	struct Channel *chptr = data->chptr;

	if (!MyClient(client_p))
		return;

	op_dlink_list *plist = &chptr->prop_list;
	struct Property *prop = propertyset_find(plist, "ONJOIN");

	if (prop != NULL)
		sendto_one(client_p, ":%s PRIVMSG %s :%s", chptr->chname, chptr->chname, prop->value);
}
