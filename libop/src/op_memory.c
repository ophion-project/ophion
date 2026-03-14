/*
 *  Ophion IRC Daemon
 *  libop/src/op_memory.c: Out-of-memory handler.
 *
 *  Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 *  Copyright (C) 1996-2002 Hybrid Development Team
 *  Copyright (C) 2002-2005 ircd-ratbox development team
 *  Copyright (C) 2024-2025 Ophion IRC Daemon contributors
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301
 *  USA
 */

#include <libop_config.h>
#include <op_lib.h>

/*
 * op_outofmemory - called when malloc/realloc returns NULL.
 *
 * The re-entrancy guard handles the pathological case where op_lib_log or
 * op_lib_restart itself triggers another allocation failure; in that case
 * we fall straight through to abort() rather than looping infinitely.
 */
void
op_outofmemory(void)
{
	static volatile int was_here = 0;

	if (was_here)
		abort();

	was_here = 1;

	op_lib_log("Out of memory: restarting server...");
	op_lib_restart("Out of Memory");

	/* op_lib_restart should not return, but abort() if it does. */
	abort();
}
