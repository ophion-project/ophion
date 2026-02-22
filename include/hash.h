/*
 * ophion: next-generation ircd.
 * hash.h: Hash table declarations.
 *
 * Copyright (C) 1990 Jarkko Oikarinen and University of Oulu, Co Center
 * Copyright (C) 1996-2002 Hybrid Development Team
 * Copyright (C) 2002-2004 ircd-ratbox development team
 * Copyright (C) 2025      ophion development team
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
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#ifndef OPHION_HASH_H
#define OPHION_HASH_H

#include "rb_dictionary.h"
#include "rb_radixtree.h"

/* -------------------------------------------------------------------------
 * Global tree handles
 * ---------------------------------------------------------------------- */

extern rb_dictionary *nd_dict;       /* nick-delay entries */
extern rb_radixtree  *resv_tree;     /* channel/nick RESVs */
extern rb_radixtree  *channel_tree;  /* all channels */

/* -------------------------------------------------------------------------
 * FNV hash constants
 * ---------------------------------------------------------------------- */

/* FNV-1a 32-bit offset basis. */
#define FNV1_32_INIT 0x811c9dc5UL

/* -------------------------------------------------------------------------
 * Nominal capacity constants
 *
 * These no longer govern fixed array allocations (tables are now radixtrees),
 * but remain for stats display and compatibility.
 * ---------------------------------------------------------------------- */

#define U_MAX_BITS    17
#define U_MAX         131072   /* 2^17 — client table */
#define CH_MAX_BITS   16
#define CH_MAX        65536    /* 2^16 — channel table */
#define HOST_MAX_BITS 17
#define HOST_MAX      131072   /* 2^17 — hostname table */
#define R_MAX_BITS    10
#define R_MAX         1024     /* 2^10 — resv table */
#define CLI_CONNID_MAX 4096    /* connection-ID dictionary */

/* -------------------------------------------------------------------------
 * Forward declarations
 * ---------------------------------------------------------------------- */

struct Client;
struct Channel;
struct ConfItem;

/* -------------------------------------------------------------------------
 * Initialisation
 * ---------------------------------------------------------------------- */

void init_hash(void);

/* -------------------------------------------------------------------------
 * FNV hash functions
 * ---------------------------------------------------------------------- */

uint32_t fnv_hash_upper(const unsigned char *s, int bits);
uint32_t fnv_hash(const unsigned char *s, int bits);
uint32_t fnv_hash_len(const unsigned char *s, int bits, int len);
uint32_t fnv_hash_upper_len(const unsigned char *s, int bits, int len);

/* -------------------------------------------------------------------------
 * Client (nick / UID) lookup
 * ---------------------------------------------------------------------- */

void           add_to_client_hash(const char *name, struct Client *client_p);
void           del_from_client_hash(const char *name, struct Client *client_p);
struct Client *find_client(const char *name);
struct Client *find_named_client(const char *name);
struct Client *find_server(struct Client *source_p, const char *name);

void           add_to_id_hash(const char *id, struct Client *client_p);
void           del_from_id_hash(const char *id, struct Client *client_p);
struct Client *find_id(const char *name);

/* -------------------------------------------------------------------------
 * Channel lookup
 * ---------------------------------------------------------------------- */

struct Channel *get_or_create_channel(struct Client *client_p,
				      const char *chname, bool *isnew);
void            del_from_channel_hash(const char *name, struct Channel *chptr);
struct Channel *find_channel(const char *name);

/* -------------------------------------------------------------------------
 * Hostname lookup
 * ---------------------------------------------------------------------- */

void          add_to_hostname_hash(const char *hostname, struct Client *client_p);
void          del_from_hostname_hash(const char *hostname, struct Client *client_p);
rb_dlink_node *find_hostname(const char *hostname);

/* -------------------------------------------------------------------------
 * RESV lookup
 * ---------------------------------------------------------------------- */

void            add_to_resv_hash(const char *name, struct ConfItem *aconf);
void            del_from_resv_hash(const char *name, struct ConfItem *aconf);
struct ConfItem *hash_find_resv(const char *name);
void            clear_resv_hash(void);

/* -------------------------------------------------------------------------
 * Connection-ID lookup
 * ---------------------------------------------------------------------- */

void           add_to_cli_connid_hash(struct Client *client_p, uint32_t id);
void           del_from_cli_connid_hash(uint32_t id);
struct Client *find_cli_connid_hash(uint32_t connid);

#endif /* OPHION_HASH_H */
