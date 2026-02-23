/*
 * include/propertyset.h
 * Copyright (c) 2020 Ariadne Conill <ariadne@dereferenced.org>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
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
	const char *value;		/* proposed value for SET operations; NULL otherwise */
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

/*
 * propertyset_add_raw - upsert a property without a Client pointer.
 *
 * Identical to propertyset_add() but takes the setter name as a plain
 * string and an explicit set_at timestamp.  Used when loading properties
 * from persistent storage (services DB) where no live Client object is
 * available.  The persistent flag is NOT set by this function; callers
 * that load from the DB must set prop->persistent = true afterwards.
 */
struct Property *propertyset_add_raw(op_dlink_list *prop_list, const char *name,
                                     const char *value, const char *setter_name,
                                     time_t set_at);

void propertyset_delete(op_dlink_list *prop_list, const char *name);
struct Property *propertyset_find(const op_dlink_list *prop_list, const char *name);
void propertyset_clear(op_dlink_list *prop_list);

#endif
