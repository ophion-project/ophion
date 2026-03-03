/*
 * ophion: an advanced internet relay chat daemon.
 * m_ircx_prop_ownerkey.c: Provides support for the OWNERKEY channel property.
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
#include "s_conf.h"
#include "s_serv.h"
#include "send.h"
#include "supported.h"
#include "hash.h"
#include "propertyset.h"

static const char ircx_prop_ownerkey_desc[] = "Provides support for the OWNERKEY channel property";

static void h_prop_channel_join(void *);
static void h_prop_authorize(void *);
static void h_prop_change_ownerkey(void *);

mapi_hfn_list_av1 ircx_prop_ownerkey_hfnlist[] = {
	{ "channel_join", (hookfn) h_prop_channel_join, HOOK_NORMAL },
	{ "prop_show", (hookfn) h_prop_authorize, HOOK_NORMAL },
	{ "prop_chan_write", (hookfn) h_prop_authorize, HOOK_NORMAL },
	{ "prop_change", (hookfn) h_prop_change_ownerkey, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

DECLARE_MODULE_AV2(ircx_prop_ownerkey, NULL, NULL, NULL, NULL, ircx_prop_ownerkey_hfnlist, NULL, NULL, ircx_prop_ownerkey_desc);

/* handle OWNERKEY property on channel join: grants +q (channel-owner) */
static void
h_prop_channel_join(void *vdata)
{
	hook_data_channel_activity *data = (hook_data_channel_activity *)vdata;
	struct Client *client_p = data->client;
	struct Channel *chptr = data->chptr;

	if (!MyClient(client_p))
		return;

	if (op_likely(data->key == NULL))
		return;

	op_dlink_list *plist = &chptr->prop_list;
	struct Property *prop = propertyset_find(plist, "OWNERKEY");

	if (prop == NULL)
		return;

	if (strcmp(prop->value, data->key))
		return;

	const char *para[] = {"+q", client_p->name};
	set_channel_mode(client_p, &me, chptr, NULL, 2, para);
}

static void
h_prop_authorize(void *vdata)
{
	hook_data_prop_activity *data = vdata;

	if (!IsChanPrefix(*data->target))
		return;

	if (!op_strcasecmp(data->key, "OWNERKEY"))
		data->approved = data->alevel >= CHFL_OWNER;
}

/*
 * h_prop_change_ownerkey - restrict broadcast of OWNERKEY prop changes
 *
 * OWNERKEY is a sensitive property (it is effectively a channel password
 * granting owner status).  Only channel owners/admins should receive
 * prop_change notifications for it; broadcasting it to all members would
 * leak the key to regular users via the ophion/prop-notify capability.
 *
 * Set min_broadcast_alevel = CHFL_OWNER so that cap_prop_notify only
 * delivers the change notification to members with admin (owner) level.
 */
static void
h_prop_change_ownerkey(void *vdata)
{
	hook_data_prop_activity *data = vdata;

	if (!IsChanPrefix(*data->target))
		return;

	if (!op_strcasecmp(data->key, "OWNERKEY"))
		data->min_broadcast_alevel = CHFL_OWNER;
}
