/*
 * ophion: an advanced internet relay chat daemon.
 * channel_access.h: Channel access list interface.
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

#ifndef __OPHION_CHANNEL_ACCESS_H_GUARD
#define __OPHION_CHANNEL_ACCESS_H_GUARD

#include "ircd_defs.h"
#include "client.h"
#include "channel.h"
#include "setup.h"

extern struct AccessEntry *channel_access_upsert(struct Channel *chptr, struct Client *source_p, const char *mask, unsigned int flags);
extern struct AccessEntry *channel_access_find(struct Channel *chptr, const char *mask);
extern void channel_access_delete(struct Channel *chptr, const char *mask);
extern void channel_access_clear(struct Channel *chptr);
extern struct AccessEntry *channel_access_match(struct Channel *chptr, struct Client *client_p);
extern struct AccessEntry *channel_access_best_match(struct Channel *chptr, struct Client *client_p);
extern int channel_access_delete_wildcard(struct Channel *chptr, const char *pattern);

#endif
