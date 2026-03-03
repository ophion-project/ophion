/*
 * ophion: an advanced internet relay chat daemon.
 * drain.c: prevents new, non-exempt users from connecting to this server.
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
#include "s_conf.h"

static void check_new_user(void *data);

mapi_hfn_list_av1 drain_hfnlist[] = {
	{ "new_local_user", (hookfn) check_new_user, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

static const char drain_desc[] = "Prevents new, non-exempt users from connecting to this server.";

DECLARE_MODULE_AV2(drain, NULL, NULL, NULL, NULL, drain_hfnlist, NULL, NULL, drain_desc);

static void
check_new_user(void *vdata)
{
	struct Client *source_p = vdata;
	const char *drain_reason = ConfigFileEntry.drain_reason;

	if (drain_reason == NULL)
		drain_reason = "This server is not accepting connections.";

	if (IsExemptKline(source_p))
		return;

	exit_client(source_p, source_p, &me, drain_reason);
}
