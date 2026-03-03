/*
 * ophion: an advanced internet relay chat daemon.
 * chm_operonly_compat.c: emulated channel mode +O converted into +i and +I $o.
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
#include "client.h"
#include "hook.h"
#include "ircd.h"
#include "chmode.h"

static const char chm_operonly_compat[] =
	"Adds an emulated channel mode +O which is converted into mode +i and +I $o";

static int _modinit(void);
static void _moddeinit(void);
static void chm_operonly(struct Client *source_p, struct Channel *chptr,
	int alevel, int parc, int *parn,
	const char **parv, int *errors, int dir, char c, long mode_type);

DECLARE_MODULE_AV2(chm_operonly_compat, _modinit, _moddeinit, NULL, NULL, NULL, NULL, NULL, chm_operonly_compat);

static int
_modinit(void)
{
	chmode_table['O'].set_func = chm_operonly;
	chmode_table['O'].mode_type = 0;
	return 0;
}

static void
_moddeinit(void)
{
	chmode_table['O'].set_func = chm_nosuch;
	chmode_table['O'].mode_type = 0;
}

static void
chm_operonly(struct Client *source_p, struct Channel *chptr,
	int alevel, int parc, int *parn,
	const char **parv, int *errors, int dir, char c, long mode_type)
{
	int newparn = 0;
	const char *newparv[] = { "$o" };

	if (MyClient(source_p))
	{
		chm_simple(source_p, chptr, alevel, parc, parn, parv,
			errors, dir, 'i', MODE_INVITEONLY);
		chm_ban(source_p, chptr, alevel, 1, &newparn, newparv,
			errors, dir, 'I', CHFL_INVEX);
	}
	else
	{
		chm_nosuch(source_p, chptr, alevel, parc, parn, parv,
			errors, dir, c, mode_type);
	}
}
