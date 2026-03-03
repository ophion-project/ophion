/*
 * ophion: an advanced internet relay chat daemon.
 * m_ircx_anonkill.c: user mode +K for anonymous (SYSTEM) kills.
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
 * Anonymous kill module. Provides user mode +K which causes KILL
 * messages to show "SYSTEM" instead of the operator's name, similar
 * to Microsoft Exchange Chat / IRCX behavior.
 *
 * Only operators with the "mode:anonkill" privilege may set +K.
 * When +K is active, kill quit messages show:
 *   "Killed (SYSTEM (reason))" instead of "Killed (opernick (reason))"
 *
 * Configuration:
 *   privset "admin" {
 *       privs = oper:admin, mode:anonkill;
 *   };
 *
 * The oper can toggle anonymous kills on/off with:
 *   /MODE yournick +K   (enable anonymous kills)
 *   /MODE yournick -K   (disable, show real name)
 */

#include "stdinc.h"
#include "modules.h"
#include "hook.h"
#include "client.h"
#include "ircd.h"
#include "send.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "s_user.h"
#include "numeric.h"

static const char ircx_anonkill_desc[] =
	"Provides user mode +K for anonymous (SYSTEM) kills";

static void check_umode_change(void *data);

mapi_hfn_list_av1 ircx_anonkill_hfnlist[] = {
	{ "umode_changed", (hookfn) check_umode_change, HOOK_NORMAL },
	{ NULL, NULL, HOOK_NORMAL }
};

static int
_modinit(void)
{
	user_modes['K'] = find_umode_slot();
	construct_umodebuf();
	return 0;
}

static void
_moddeinit(void)
{
	user_modes['K'] = 0;
	construct_umodebuf();
}

DECLARE_MODULE_AV2(ircx_anonkill, _modinit, _moddeinit,
	NULL, NULL, ircx_anonkill_hfnlist, NULL, NULL, ircx_anonkill_desc);

/*
 * Only allow opers with mode:anonkill to set +K.
 * Automatically remove +K if the user is not an oper.
 */
static void
check_umode_change(void *vdata)
{
	hook_data_umode_changed *data     = vdata;
	struct Client           *source_p = data->client;

	if (!MyClient(source_p))
		return;

	/* didn't change +K, nothing to do */
	if (!((data->oldumodes ^ source_p->umodes) & user_modes['K']))
		return;

	if (source_p->umodes & user_modes['K'])
	{
		/* trying to set +K -- must be oper with anonkill priv */
		if (!IsOper(source_p) || !HasPrivilege(source_p, "mode:anonkill"))
		{
			source_p->umodes &= ~user_modes['K'];
			sendto_one_notice(source_p,
				":You need the mode:anonkill privilege to use +K");
			return;
		}

		sendto_one_notice(source_p,
			":Anonymous kill mode enabled - kills will show as SYSTEM");
	}
}
