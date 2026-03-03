/*
 * ophion: an advanced internet relay chat daemon.
 * cap_prop_notify.c: implement the ophion/prop-notify client capability.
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

static const char cap_prop_notify_desc[] =
	"Provides the ophion/prop-notify client capability";

static void cap_prop_notify_change(hook_data_prop_activity *);

unsigned int CLICAP_PROP_NOTIFY = 0;

mapi_hfn_list_av1 cap_prop_notify_hfnlist[] = {
	{ "prop_change", (hookfn) cap_prop_notify_change, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

mapi_cap_list_av2 cap_prop_notify_cap_list[] = {
	{ MAPI_CAP_CLIENT, "ophion/prop-notify", NULL, &CLICAP_PROP_NOTIFY },
	{ 0, NULL, NULL, NULL },
};

/*
 * cap_prop_notify_change
 *
 * Hook handler invoked whenever a property changes on a channel or user.
 * Dispatches a PROP message to all capable observers of that entity.
 */
static void
cap_prop_notify_change(hook_data_prop_activity *data)
{
	char prefix[BUFSIZE];

	if (IsPerson(data->client))
		snprintf(prefix, sizeof prefix, "%s!%s@%s",
		         data->client->name, data->client->username,
		         data->client->host);
	else
		op_strlcpy(prefix, data->client->name, sizeof prefix);

	if (IsChanPrefix(*data->target)) {
		struct Channel *chptr = (void *) data->target_ptr;
		struct Client *client = (void *) data->client;

		/*
		 * Respect the visibility hierarchy: if the prop change set
		 * min_broadcast_alevel, only send to members at that level or above.
		 * For example, OWNERKEY changes are only sent to channel owners
		 * (CHFL_OWNER) to avoid leaking the key to regular members.
		 */
		sendto_channel_local_with_capability(client, data->min_broadcast_alevel,
		        CLICAP_PROP_NOTIFY, 0, chptr,
		        ":%s PROP %s %s :%s", prefix, data->target,
		        data->key, data->value);
	} else if (strncmp(data->target, "account:", 8)) {
		/* user prop: notify users on common channels */
		struct Client *target_p = (void *) data->target_ptr;

		if (target_p != NULL && IsPerson(target_p))
			sendto_common_channels_local(target_p, CLICAP_PROP_NOTIFY, 0,
			        ":%s PROP %s %s :%s", prefix, data->target,
			        data->key, data->value);
	}
}

DECLARE_MODULE_AV2(cap_prop_notify, NULL, NULL, NULL, NULL,
                   cap_prop_notify_hfnlist, cap_prop_notify_cap_list,
                   NULL, cap_prop_notify_desc);
