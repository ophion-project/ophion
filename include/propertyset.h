/*
 * ophion: an advanced internet relay chat daemon.
 * propertyset.h: Generic key/value property list interface.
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

#ifndef __OPHION_PROPERTYSET_H_GUARD
#define __OPHION_PROPERTYSET_H_GUARD

#include "ircd_defs.h"
#include "client.h"
#include "setup.h"

struct Property {
	char *name;
	char *value;
	time_t set_at;
	char *setter;

	/*
	 * persistent — if true, this property survives a server restart.
	 * Persistent account properties are saved to the services SQLite DB
	 * and reloaded when the account is next identified.
	 *
	 * The flag is LOCAL to each server; TPROP/BTPROP propagation does
	 * not carry it.  Each server independently decides which account
	 * properties to persist.  Network synchronisation via burst restores
	 * any property that was lost between restarts before this server
	 * reconnects to the network.
	 *
	 * Only account:{name} targets support persistence today.
	 * Channel and user properties are always ephemeral.
	 */
	bool persistent;

	op_dlink_node prop_node;
};

enum PropMatchRequest {
	PROP_EXISTS,
	PROP_READ,
	PROP_WRITE,
};

struct PropMatch {
	const char *target_name;
	const char *key;
	const char *value;
	void *target;
	op_dlink_list *prop_list;
	enum PropMatchRequest match_request;
	enum PropMatchRequest match_grant;
	bool redistribute;
	struct Client *source_p;
	int alevel;
	time_t creation_ts;
	time_t update_ts;
};

struct Property *propertyset_add(op_dlink_list *prop_list, const char *name, const char *value, struct Client *setter_p);
struct Property *propertyset_add_raw(op_dlink_list *prop_list, const char *name,
                                     const char *value, const char *setter_name,
                                     time_t set_at);
void propertyset_delete(op_dlink_list *prop_list, const char *name);
struct Property *propertyset_find(const op_dlink_list *prop_list, const char *name);
void propertyset_clear(op_dlink_list *prop_list);

#endif
