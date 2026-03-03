/*
 * ophion: an advanced internet relay chat daemon.
 * no_kill_services.c: prevents operators from killing network services.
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

static const char nokill_desc[] = "Prevents operators from killing services";

static void block_services_kill(void *data);

mapi_hfn_list_av1 no_kill_services_hfnlist[] = {
	{ "can_kill", (hookfn) block_services_kill, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

DECLARE_MODULE_AV2(no_kill_services, NULL, NULL, NULL, NULL,
	no_kill_services_hfnlist, NULL, NULL, nokill_desc);

static void
block_services_kill(void *vdata)
{
	hook_data_client_approval *data = (hook_data_client_approval *) vdata;

	if (!MyClient(data->client))
		return;
	if (!data->approved)
		return;

	if (IsService(data->target))
	{
		sendto_one_numeric(data->client, ERR_ISCHANSERVICE,
			"KILL %s :Cannot kill a network service", data->target->name);
		data->approved = 0;
	}
}
