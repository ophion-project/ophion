/*
 * ophion: an advanced internet relay chat daemon.
 * chantype_dummy.c: secondary global channel type (>).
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
#include "ircd.h"
#include "supported.h"

static const char chantype_desc[] = "Secondary global channel type (>)";

static int _modinit(void);
static void _moddeinit(void);

DECLARE_MODULE_AV2(chantype_dummy, _modinit, _moddeinit, NULL, NULL, NULL, NULL, NULL, chantype_desc);

static int
_modinit(void)
{
	CharAttrs['>'] |= CHANPFX_C;
	chantypes_update();
	return 0;
}

static void
_moddeinit(void)
{
	CharAttrs['>'] &= ~CHANPFX_C;
	chantypes_update();
}
