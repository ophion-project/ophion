/*
 * ophion: an advanced internet relay chat daemon.
 * operhash.c: Reference-counted storage of oper nick!user@host strings.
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

#include <op_lib.h>
#include "stdinc.h"
#include "match.h"
#include "hash.h"
#include "operhash.h"
#include "op_radixtree.h"

static op_radixtree *operhash_tree = NULL;

struct operhash_entry
{
	unsigned int refcount;
	char name[];
};

void
init_operhash(void)
{
	operhash_tree = op_radixtree_create("operhash", NULL);
}

const char *
operhash_add(const char *name)
{
	struct operhash_entry *ohash;

	if(EmptyString(name))
		return NULL;

	ohash = op_radixtree_retrieve(operhash_tree, name);
	if(ohash != NULL)
	{
		ohash->refcount++;
		return ohash->name;
	}

	size_t len = strlen(name) + 1;
	ohash = op_malloc(sizeof(struct operhash_entry) + len);
	ohash->refcount = 1;
	memcpy(ohash->name, name, len);
	op_radixtree_add(operhash_tree, ohash->name, ohash);

	return ohash->name;
}

const char *
operhash_find(const char *name)
{
	return op_radixtree_retrieve(operhash_tree, name);
}

void
operhash_delete(const char *name)
{
	struct operhash_entry *ohash = op_radixtree_retrieve(operhash_tree, name);

	if(ohash == NULL)
		return;

	if(--ohash->refcount == 0)
	{
		op_radixtree_delete(operhash_tree, ohash->name);
		op_free(ohash);
	}
}
