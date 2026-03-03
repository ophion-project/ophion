/*
 * ophion: an advanced internet relay chat daemon.
 * m_ircx_auditorium.c: IRCX auditorium channel mode (+x).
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
 * IRCX Auditorium mode (+x)
 *
 * When enabled on a channel, normal (non-op) members cannot see each
 * other.  JOIN/PART notifications for non-ops are suppressed for other
 * non-ops, and NAMES only shows operators to regular members.
 *
 * The mode flag is dynamically allocated via cflag_add('x') so the core
 * channel functions use chmode_flags['x'] to detect auditorium channels.
 * When the module is not loaded, chmode_flags['x'] == 0 and no auditorium
 * filtering occurs.
 *
 * Note: +u is reserved for IRCX NOKNOCK mode per draft-pfenning-irc-extensions-04.
 */

#include "stdinc.h"
#include "channel.h"
#include "client.h"
#include "modules.h"
#include "chmode.h"

static const char ircx_auditorium_desc[] =
	"Provides IRCX auditorium channel mode (+x) that hides non-ops from each other";

static unsigned int MODE_AUDITORIUM;

static int
modinit(void)
{
	MODE_AUDITORIUM = cflag_add('x', chm_simple);
	if (MODE_AUDITORIUM == 0)
		return -1;

	return 0;
}

static void
moddeinit(void)
{
	cflag_orphan('x');
}

DECLARE_MODULE_AV2(ircx_auditorium, modinit, moddeinit, NULL, NULL, NULL, NULL, NULL, ircx_auditorium_desc);
