/*
 * include/bans_db.h — in-process persistent ban storage
 *
 * Replaces the legacy bandb helper-process + bandbi IPC layer with a
 * direct SQLite connection opened inside the ircd process, matching the
 * approach already used by services_db.c.
 *
 * Seven ban classes are supported: KLINE, DLINE, XLINE, RESV, GAG,
 * NOCHANNEL, NONICK.  Each has its own table; all tables share the
 * same column layout.
 *
 * Copyright (c) 2026 Ophion development team.  BSD 3-Clause.
 */

#ifndef INCLUDED_bans_db_h
#define INCLUDED_bans_db_h

#include <stdbool.h>
#include <time.h>

/* -----------------------------------------------------------------------
 * ban_type — the seven persistent ban classes.
 * --------------------------------------------------------------------- */
typedef enum
{
	BAN_KLINE = 0,  /* K-line:    mask1=user  mask2=host              */
	BAN_DLINE,      /* D-line:    mask1=ip/cidr  mask2 unused         */
	BAN_XLINE,      /* X-line:    mask1=gecos pattern  mask2 unused   */
	BAN_RESV,       /* RESV:      mask1=nick or channel  mask2 unused */
	BAN_GAG,        /* GAG:       mask1=user@host  mask2 unused       */
	BAN_NOCHANNEL,  /* NOCHANNEL: mask1=channel pattern  mask2 unused */
	BAN_NONICK,     /* NONICK:    mask1=nick pattern  mask2 unused    */
	BAN_TYPE_COUNT
} ban_type;

/* -----------------------------------------------------------------------
 * Callbacks used by the load functions.
 * --------------------------------------------------------------------- */

/*
 * bans_db_row_fn — fired once per non-GAG row during bans_db_apply_all().
 *
 *  type      — ban class
 *  mask1     — primary mask (user for KLINE, ip for DLINE, etc.)
 *  mask2     — secondary mask (host for KLINE; empty string for others)
 *  oper      — who placed the ban
 *  reason    — reason text
 *  perm      — true if the ban is permanent (never expires on its own)
 *  expire_at — absolute expiry timestamp; 0 = no automatic expiry
 */
typedef void (*bans_db_row_fn)(ban_type    type,
                               const char *mask1,
                               const char *mask2,
                               const char *oper,
                               const char *reason,
                               bool        perm,
                               time_t      expire_at);

/*
 * bans_db_gag_fn — fired once per GAG row during bans_db_load_gags().
 *
 *  mask      — user@host pattern being silenced
 *  setter    — oper who placed the gag
 *  reason    — reason text
 *  expire_at — absolute expiry timestamp; 0 = permanent
 */
typedef void (*bans_db_gag_fn)(const char *mask,
                               const char *setter,
                               const char *reason,
                               time_t      expire_at);

/* -----------------------------------------------------------------------
 * Lifecycle
 * --------------------------------------------------------------------- */

/*
 * bans_db_init — open (or create) the ban database.
 *
 * Must be called once during ircd startup before any other bans_db_*
 * function.  Returns true on success; logs and returns false on failure
 * (the ircd will abort on false since persistent bans are critical).
 */
bool bans_db_init(void);

/* bans_db_shutdown — close the database cleanly on ircd exit. */
void bans_db_shutdown(void);

/* -----------------------------------------------------------------------
 * Write operations
 * --------------------------------------------------------------------- */

/*
 * bans_db_add — persist a new ban entry.
 *
 *  mask2     may be NULL for non-KLINE types (stored as empty string).
 *  perm      true  → permanent ban; expire_at is advisory only.
 *            false → temporary; expire_at > 0 gives the absolute expiry.
 *  expire_at 0     → no automatic expiry (used with perm=true as well as
 *                     for resvs/xlines which never auto-expire).
 *
 * Duplicate (mask1, mask2) entries are replaced atomically.
 */
void bans_db_add(ban_type    type,
                 const char *mask1,
                 const char *mask2,
                 const char *oper,
                 const char *reason,
                 bool        perm,
                 time_t      expire_at);

/*
 * bans_db_del — remove a ban by mask.
 *
 *  mask2 may be NULL; only mask1 is matched for non-KLINE types.
 */
void bans_db_del(ban_type type, const char *mask1, const char *mask2);

/* -----------------------------------------------------------------------
 * Read / apply operations
 * --------------------------------------------------------------------- */

/*
 * bans_db_apply_all — clear the current in-memory ban state and reload
 * all K/D/X/RESV bans from the database.
 *
 * This is what rehash_bans() calls.  It:
 *   1. Clears address-conf and s_newconf ban lists.
 *   2. Iterates every non-GAG row, validates it, and installs it.
 *   3. Calls check_banned_lines() to disconnect newly-banned clients.
 *
 * GAG entries are NOT touched here; use bans_db_load_gags() separately.
 */
void bans_db_apply_all(void);

/*
 * bans_db_load_gags — iterate every GAG row and call cb for each one.
 *
 * Expired entries are deleted from the database as they are encountered.
 * The caller is responsible for populating the in-memory gag list.
 */
void bans_db_load_gags(bans_db_gag_fn cb);

/*
 * bans_db_wildban_fn — fired once per NOCHANNEL or NONICK row.
 *
 *  pattern  — wildcard pattern (e.g., #evil*, badnick*)
 *  setter   — oper who placed the ban
 *  reason   — reason text
 */
typedef void (*bans_db_wildban_fn)(const char *pattern,
                                   const char *setter,
                                   const char *reason);

/*
 * bans_db_load_nochannel — iterate every NOCHANNEL row and call cb.
 * bans_db_load_nonick    — iterate every NONICK row and call cb.
 *
 * The caller is responsible for populating the in-memory lists.
 */
void bans_db_load_nochannel(bans_db_wildban_fn cb);
void bans_db_load_nonick(bans_db_wildban_fn cb);

/*
 * bans_db_clear — delete all rows of the given ban type from the database.
 *
 * Does NOT clear in-memory state; callers must do that themselves.
 */
void bans_db_clear(ban_type type);

#endif /* INCLUDED_bans_db_h */
