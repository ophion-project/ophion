/*
 * ophion: an advanced internet relay chat daemon.
 * account.h: IRC account tracking interface.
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

#ifndef __OPHION_ACCOUNT_H_GUARD
#define __OPHION_ACCOUNT_H_GUARD

#include "ircd_defs.h"
#include "client.h"
#include "setup.h"
#include "op_radixtree.h"

struct Account {
	char *name;
	time_t creation_ts;
	op_dlink_list prop_list;
};

extern op_radixtree *account_dict;

extern void account_init(void);
extern struct Account *account_find(const char *name, bool create, bool *new);

#endif
