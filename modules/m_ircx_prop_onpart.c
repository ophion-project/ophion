/*
 * ophion: an advanced internet relay chat daemon.
 * m_ircx_prop_onpart.c: Provides support for the ONPART channel property.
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

static const char ircx_prop_onpart_desc[] = "Provides support for the ONPART channel property";

static void h_prop_channel_part(void *);

mapi_hfn_list_av1 ircx_prop_onpart_hfnlist[] = {
	{ "channel_part", (hookfn) h_prop_channel_part, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

DECLARE_MODULE_AV2(ircx_prop_onpart, NULL, NULL, NULL, NULL, ircx_prop_onpart_hfnlist, NULL, NULL, ircx_prop_onpart_desc);

/* handle ONPART property -- sends NOTICE to parting user per IRCX spec */
static void
h_prop_channel_part(void *vdata)
{
	hook_data_channel_activity *data = (hook_data_channel_activity *)vdata;
	struct Client *client_p = data->client;
	struct Channel *chptr = data->chptr;

	if (!MyClient(client_p))
		return;

	op_dlink_list *plist = &chptr->prop_list;
	struct Property *prop = propertyset_find(plist, "ONPART");

	if (prop != NULL)
		sendto_one(client_p, ":%s NOTICE %s :%s", chptr->chname, client_p->name, prop->value);
}
