/*
 * ophion: an advanced internet relay chat daemon.
 * account.c: IRC account (services identity) tracking.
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
#include "account.h"

op_radixtree *account_dict;

void
account_init(void)
{
	account_dict = op_radixtree_create("account", irccasecanon);
}

struct Account *
account_find(const char *name, bool create, bool *new)
{
	struct Account *account_p = op_radixtree_retrieve(account_dict, name);

	if(account_p != NULL)
		return account_p;

	if(!create)
		return NULL;

	account_p = op_malloc(sizeof(*account_p));
	account_p->name = op_strdup(name);
	account_p->creation_ts = op_current_time();

	if(new)
		*new = true;

	op_radixtree_add(account_dict, account_p->name, account_p);

	return account_p;
}
