/*
 * ophion: an advanced internet relay chat daemon.
 * propertyset.c: Generic key/value property list management.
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
#include "ircd.h"
#include "s_assert.h"
#include "send.h"
#include "s_conf.h"
#include "client.h"
#include "logger.h"
#include "propertyset.h"

struct Property *
propertyset_find(const op_dlink_list *prop_list, const char *name)
{
	op_dlink_node *cur;

	OP_DLINK_FOREACH(cur, prop_list->head)
	{
		struct Property *prop = cur->data;

		if(!strcasecmp(prop->name, name))
			return prop;
	}

	return NULL;
}

static void
property_free(op_dlink_list *prop_list, struct Property *prop)
{
	s_assert(prop != NULL);

	op_dlinkDelete(&prop->prop_node, prop_list);
	op_free(prop->name);
	op_free(prop->value);
	op_free(prop->setter);
	op_free(prop);
}

void
propertyset_delete(op_dlink_list *prop_list, const char *name)
{
	struct Property *prop = propertyset_find(prop_list, name);

	if(prop != NULL)
		property_free(prop_list, prop);
}

void
propertyset_clear(op_dlink_list *prop_list)
{
	op_dlink_node *cur, *next;

	OP_DLINK_FOREACH_SAFE(cur, next, prop_list->head)
		property_free(prop_list, cur->data);
}

struct Property *
propertyset_add(op_dlink_list *prop_list, const char *name, const char *value,
		struct Client *setter_p)
{
	propertyset_delete(prop_list, name);

	struct Property *prop = op_malloc(sizeof(*prop));
	prop->set_at     = op_current_time();
	prop->name       = op_strdup(name);
	prop->value      = op_strdup(value);
	prop->setter     = op_strdup(setter_p->name);
	prop->persistent = false;

	op_dlinkAdd(prop, &prop->prop_node, prop_list);

	return prop;
}

struct Property *
propertyset_add_raw(op_dlink_list *prop_list, const char *name, const char *value,
		    const char *setter_name, time_t set_at)
{
	propertyset_delete(prop_list, name);

	struct Property *prop = op_malloc(sizeof(*prop));
	prop->set_at     = set_at;
	prop->name       = op_strdup(name);
	prop->value      = op_strdup(value);
	prop->setter     = op_strdup(setter_name ? setter_name : "");
	prop->persistent = false;

	op_dlinkAdd(prop, &prop->prop_node, prop_list);

	return prop;
}
