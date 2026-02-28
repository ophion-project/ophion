/*
 * ircd/bans_db.c — in-process persistent ban storage
 *
 * Replaces the old bandb subprocess + bandbi IPC layer.  Opens ban.db
 * directly via the sqlite3 amalgamation (same as services_db.c) so there
 * is no helper process to manage, no letter-coded IPC protocol, and no
 * deferred-pending-list to worry about.  All operations are synchronous.
 *
 * Schema:  seven tables (kline, dline, xline, resv, gag, nochannel,
 * nonick) with identical column layout.  Duplicate (mask1, mask2) pairs
 * are replaced atomically using INSERT OR REPLACE so callers never need
 * to check for conflicts.  An explicit expire_at column replaces the old
 * hack of encoding hold time inside the reason string as
 * "reason|timestamp".
 *
 * Copyright (c) 2026 Ophion development team.  BSD 3-Clause.
 */

#include "stdinc.h"
#include "bans_db.h"
#include "client.h"
#include "s_conf.h"
#include "s_newconf.h"
#include "hostmask.h"
#include "hash.h"
#include "channel.h"
#include "match.h"
#include "logger.h"
#include "ircd.h"
#include "reject.h"
#include "operhash.h"
#include <sqlite3.h>
#include <string.h>

/* -----------------------------------------------------------------------
 * Module-private state
 * --------------------------------------------------------------------- */

static sqlite3 *bans_db;

/* One prepared INSERT OR REPLACE per ban type. */
static sqlite3_stmt *stmt_insert[BAN_TYPE_COUNT];

/* One prepared DELETE per ban type. */
static sqlite3_stmt *stmt_delete[BAN_TYPE_COUNT];

/* One prepared SELECT * per ban type. */
static sqlite3_stmt *stmt_select[BAN_TYPE_COUNT];

static const char *const ban_table[BAN_TYPE_COUNT] = {
	"kline", "dline", "xline", "resv", "gag", "nochannel", "nonick"
};

/* -----------------------------------------------------------------------
 * Schema
 *
 * All seven tables share the same column layout.  Uniqueness is enforced
 * on (mask1, mask2) so INSERT OR REPLACE works correctly.
 * expire_at == 0  →  no automatic expiry (permanent or operator-removed).
 * expire_at  > 0  →  absolute unix timestamp after which the entry should
 *                    be treated as expired (clients may still be connected
 *                    until the next check_banned_lines() call).
 * --------------------------------------------------------------------- */

static const char bans_schema[] =
	"CREATE TABLE IF NOT EXISTS kline ("
	"  mask1      TEXT    NOT NULL,"
	"  mask2      TEXT    NOT NULL DEFAULT '',"
	"  oper       TEXT    NOT NULL DEFAULT '',"
	"  reason     TEXT    NOT NULL DEFAULT '',"
	"  set_at     INTEGER NOT NULL DEFAULT 0,"
	"  perm       INTEGER NOT NULL DEFAULT 0,"
	"  expire_at  INTEGER NOT NULL DEFAULT 0,"
	"  UNIQUE (mask1, mask2)"
	");"
	"CREATE TABLE IF NOT EXISTS dline ("
	"  mask1      TEXT    NOT NULL,"
	"  mask2      TEXT    NOT NULL DEFAULT '',"
	"  oper       TEXT    NOT NULL DEFAULT '',"
	"  reason     TEXT    NOT NULL DEFAULT '',"
	"  set_at     INTEGER NOT NULL DEFAULT 0,"
	"  perm       INTEGER NOT NULL DEFAULT 0,"
	"  expire_at  INTEGER NOT NULL DEFAULT 0,"
	"  UNIQUE (mask1, mask2)"
	");"
	"CREATE TABLE IF NOT EXISTS xline ("
	"  mask1      TEXT    NOT NULL,"
	"  mask2      TEXT    NOT NULL DEFAULT '',"
	"  oper       TEXT    NOT NULL DEFAULT '',"
	"  reason     TEXT    NOT NULL DEFAULT '',"
	"  set_at     INTEGER NOT NULL DEFAULT 0,"
	"  perm       INTEGER NOT NULL DEFAULT 0,"
	"  expire_at  INTEGER NOT NULL DEFAULT 0,"
	"  UNIQUE (mask1, mask2)"
	");"
	"CREATE TABLE IF NOT EXISTS resv ("
	"  mask1      TEXT    NOT NULL,"
	"  mask2      TEXT    NOT NULL DEFAULT '',"
	"  oper       TEXT    NOT NULL DEFAULT '',"
	"  reason     TEXT    NOT NULL DEFAULT '',"
	"  set_at     INTEGER NOT NULL DEFAULT 0,"
	"  perm       INTEGER NOT NULL DEFAULT 0,"
	"  expire_at  INTEGER NOT NULL DEFAULT 0,"
	"  UNIQUE (mask1, mask2)"
	");"
	"CREATE TABLE IF NOT EXISTS gag ("
	"  mask1      TEXT    NOT NULL,"
	"  mask2      TEXT    NOT NULL DEFAULT '',"
	"  oper       TEXT    NOT NULL DEFAULT '',"
	"  reason     TEXT    NOT NULL DEFAULT '',"
	"  set_at     INTEGER NOT NULL DEFAULT 0,"
	"  perm       INTEGER NOT NULL DEFAULT 0,"
	"  expire_at  INTEGER NOT NULL DEFAULT 0,"
	"  UNIQUE (mask1, mask2)"
	");"
	"CREATE TABLE IF NOT EXISTS nochannel ("
	"  mask1      TEXT    NOT NULL,"
	"  mask2      TEXT    NOT NULL DEFAULT '',"
	"  oper       TEXT    NOT NULL DEFAULT '',"
	"  reason     TEXT    NOT NULL DEFAULT '',"
	"  set_at     INTEGER NOT NULL DEFAULT 0,"
	"  perm       INTEGER NOT NULL DEFAULT 0,"
	"  expire_at  INTEGER NOT NULL DEFAULT 0,"
	"  UNIQUE (mask1, mask2)"
	");"
	"CREATE TABLE IF NOT EXISTS nonick ("
	"  mask1      TEXT    NOT NULL,"
	"  mask2      TEXT    NOT NULL DEFAULT '',"
	"  oper       TEXT    NOT NULL DEFAULT '',"
	"  reason     TEXT    NOT NULL DEFAULT '',"
	"  set_at     INTEGER NOT NULL DEFAULT 0,"
	"  perm       INTEGER NOT NULL DEFAULT 0,"
	"  expire_at  INTEGER NOT NULL DEFAULT 0,"
	"  UNIQUE (mask1, mask2)"
	");";

/* -----------------------------------------------------------------------
 * Prepared statement SQL templates
 * --------------------------------------------------------------------- */

/* %s substitution is done at init time when we know the table name. */
#define SQL_INSERT \
	"INSERT OR REPLACE INTO %s " \
	"(mask1,mask2,oper,reason,set_at,perm,expire_at) " \
	"VALUES (?,?,?,?,?,?,?)"

#define SQL_DELETE_KLINE \
	"DELETE FROM %s WHERE mask1=? AND mask2=?"

#define SQL_DELETE_OTHER \
	"DELETE FROM %s WHERE mask1=?"

#define SQL_SELECT \
	"SELECT mask1,mask2,oper,reason,perm,expire_at FROM %s"

/* -----------------------------------------------------------------------
 * Helpers
 * --------------------------------------------------------------------- */

static void
exec_pragma(const char *sql)
{
	char *errmsg = NULL;
	if(sqlite3_exec(bans_db, sql, NULL, NULL, &errmsg) != SQLITE_OK)
	{
		ilog(L_MAIN, "bans_db: pragma error: %s", errmsg ? errmsg : "(unknown)");
		sqlite3_free(errmsg);
	}
}

static sqlite3_stmt *
prepare_stmt(const char *fmt, const char *table)
{
	char sql[256];
	sqlite3_stmt *stmt;
	snprintf(sql, sizeof(sql), fmt, table);
	if(sqlite3_prepare_v2(bans_db, sql, -1, &stmt, NULL) != SQLITE_OK)
	{
		ilog(L_MAIN, "bans_db: prepare failed for '%s': %s",
		     sql, sqlite3_errmsg(bans_db));
		return NULL;
	}
	return stmt;
}

/* -----------------------------------------------------------------------
 * Lifecycle
 * --------------------------------------------------------------------- */

bool
bans_db_init(void)
{
	const char *db_path = ircd_paths[IRCD_PATH_BANDB];
	char *errmsg = NULL;
	int i;

	if(sqlite3_open_v2(db_path, &bans_db,
	                   SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK)
	{
		ilog(L_MAIN, "bans_db: cannot open '%s': %s",
		     db_path, sqlite3_errmsg(bans_db));
		sqlite3_close(bans_db);
		bans_db = NULL;
		return false;
	}

	exec_pragma("PRAGMA journal_mode = WAL;");
	exec_pragma("PRAGMA synchronous  = NORMAL;");
	exec_pragma("PRAGMA foreign_keys = ON;");
	exec_pragma("PRAGMA busy_timeout = 5000;");
	exec_pragma("PRAGMA cache_size   = -4096;");
	exec_pragma("PRAGMA temp_store   = MEMORY;");

	if(sqlite3_exec(bans_db, bans_schema, NULL, NULL, &errmsg) != SQLITE_OK)
	{
		ilog(L_MAIN, "bans_db: schema error: %s", errmsg ? errmsg : "(unknown)");
		sqlite3_free(errmsg);
		sqlite3_close(bans_db);
		bans_db = NULL;
		return false;
	}

	for(i = 0; i < BAN_TYPE_COUNT; i++)
	{
		stmt_insert[i] = prepare_stmt(SQL_INSERT,        ban_table[i]);
		stmt_select[i] = prepare_stmt(SQL_SELECT,        ban_table[i]);

		/* KLINE has a two-column key; all others only need mask1. */
		if(i == BAN_KLINE)
			stmt_delete[i] = prepare_stmt(SQL_DELETE_KLINE, ban_table[i]);
		else
			stmt_delete[i] = prepare_stmt(SQL_DELETE_OTHER, ban_table[i]);

		if(!stmt_insert[i] || !stmt_delete[i] || !stmt_select[i])
		{
			sqlite3_close(bans_db);
			bans_db = NULL;
			return false;
		}
	}

	ilog(L_MAIN, "bans_db: opened '%s'", db_path);
	return true;
}

void
bans_db_shutdown(void)
{
	int i;
	if(!bans_db)
		return;

	for(i = 0; i < BAN_TYPE_COUNT; i++)
	{
		sqlite3_finalize(stmt_insert[i]);
		sqlite3_finalize(stmt_delete[i]);
		sqlite3_finalize(stmt_select[i]);
		stmt_insert[i] = stmt_delete[i] = stmt_select[i] = NULL;
	}

	sqlite3_close(bans_db);
	bans_db = NULL;
}

/* -----------------------------------------------------------------------
 * Write operations
 * --------------------------------------------------------------------- */

void
bans_db_add(ban_type type, const char *mask1, const char *mask2,
            const char *oper, const char *reason,
            bool perm, time_t expire_at)
{
	sqlite3_stmt *s;

	if(!bans_db || type >= BAN_TYPE_COUNT)
		return;

	s = stmt_insert[type];
	sqlite3_reset(s);

	sqlite3_bind_text(s, 1, mask1,            -1, SQLITE_TRANSIENT);
	sqlite3_bind_text(s, 2, mask2 ? mask2 : "", -1, SQLITE_TRANSIENT);
	sqlite3_bind_text(s, 3, oper  ? oper  : "", -1, SQLITE_TRANSIENT);
	sqlite3_bind_text(s, 4, reason ? reason : "", -1, SQLITE_TRANSIENT);
	sqlite3_bind_int64(s, 5, (sqlite3_int64)op_current_time());
	sqlite3_bind_int(s,  6, perm ? 1 : 0);
	sqlite3_bind_int64(s, 7, (sqlite3_int64)expire_at);

	if(sqlite3_step(s) != SQLITE_DONE)
		ilog(L_MAIN, "bans_db: INSERT failed for %s/%s: %s",
		     ban_table[type], mask1, sqlite3_errmsg(bans_db));
}

void
bans_db_del(ban_type type, const char *mask1, const char *mask2)
{
	sqlite3_stmt *s;

	if(!bans_db || type >= BAN_TYPE_COUNT)
		return;

	s = stmt_delete[type];
	sqlite3_reset(s);

	sqlite3_bind_text(s, 1, mask1,            -1, SQLITE_TRANSIENT);
	if(type == BAN_KLINE)
		sqlite3_bind_text(s, 2, mask2 ? mask2 : "", -1, SQLITE_TRANSIENT);

	if(sqlite3_step(s) != SQLITE_DONE)
		ilog(L_MAIN, "bans_db: DELETE failed for %s/%s: %s",
		     ban_table[type], mask1, sqlite3_errmsg(bans_db));
}

/* -----------------------------------------------------------------------
 * Validation helpers (moved from old bandbi.c)
 * --------------------------------------------------------------------- */

static bool
validate_kline(struct ConfItem *aconf)
{
	struct op_sockaddr_storage daddr;
	struct ConfItem *kconf;
	int aftype;
	const char *p;

	aftype = parse_netmask(aconf->host, &daddr, NULL);
	if(aftype != HM_HOST)
	{
		aftype = (aftype == HM_IPV6) ? AF_INET6 : AF_INET;
		kconf = find_conf_by_address(aconf->host, NULL, NULL,
		                             (struct sockaddr *)&daddr,
		                             CONF_KILL, aftype, aconf->user, NULL);
	}
	else
		kconf = find_conf_by_address(aconf->host, NULL, NULL, NULL,
		                             CONF_KILL, 0, aconf->user, NULL);

	/* skip if a permanent kline for this mask already exists */
	if(kconf && !(kconf->flags & CONF_FLAGS_TEMPORARY))
		return false;

	for(p = aconf->user; *p; p++)
		if(!IsUserChar(*p) && !IsKWildChar(*p))
			return false;

	for(p = aconf->host; *p; p++)
		if(!IsHostChar(*p) && !IsKWildChar(*p))
			return false;

	return true;
}

static bool
validate_dline(struct ConfItem *aconf)
{
	struct op_sockaddr_storage daddr;
	return parse_netmask(aconf->host, &daddr, NULL) != 0;
}

static bool
validate_xline(struct ConfItem *aconf)
{
	struct ConfItem *xconf = find_xline_mask(aconf->host);
	return !(xconf && !(xconf->flags & CONF_FLAGS_TEMPORARY));
}

static bool
validate_resv_channel(struct ConfItem *aconf)
{
	const char *p;

	if(hash_find_resv(aconf->host) || strlen(aconf->host) > CHANNELLEN)
		return false;

	for(p = aconf->host; *p; p++)
		if(!IsChanChar(*p))
			return false;

	return true;
}

static bool
validate_resv_nick(struct ConfItem *aconf)
{
	return clean_resv_nick(aconf->host) && !find_nick_resv(aconf->host);
}

/* -----------------------------------------------------------------------
 * Apply a single row from the database into the in-memory conf tables.
 * --------------------------------------------------------------------- */

static void
apply_ban_row(ban_type type, const char *mask1, const char *mask2,
              const char *oper, const char *reason,
              bool perm, time_t expire_at)
{
	struct ConfItem *aconf;
	time_t now = op_current_time();

	/* Drop entries that have already passed their expiry. */
	if(expire_at > 0 && expire_at <= now)
	{
		bans_db_del(type, mask1, mask2);
		return;
	}

	aconf        = make_conf();
	aconf->port  = 0;
	aconf->flags = 0;

	if(expire_at > 0)
	{
		aconf->flags |= CONF_FLAGS_TEMPORARY;
		aconf->hold   = expire_at;
	}

	aconf->info.oper = operhash_add(oper);
	aconf->passwd    = op_strdup(reason ? reason : "");

	switch(type)
	{
	case BAN_KLINE:
		aconf->status = CONF_KILL;
		aconf->user   = op_strdup(mask1);
		aconf->host   = op_strdup(mask2 && *mask2 ? mask2 : "*");
		if(!validate_kline(aconf))
		{
			free_conf(aconf);
			return;
		}
		add_conf_by_address(aconf->host, CONF_KILL, aconf->user, NULL, aconf);
		break;

	case BAN_DLINE:
		aconf->status = CONF_DLINE;
		aconf->host   = op_strdup(mask1);
		if(!validate_dline(aconf))
		{
			free_conf(aconf);
			return;
		}
		add_conf_by_address(aconf->host, CONF_DLINE, NULL, NULL, aconf);
		break;

	case BAN_XLINE:
		aconf->status = CONF_XLINE;
		aconf->host   = op_strdup(mask1);
		if(!validate_xline(aconf))
		{
			free_conf(aconf);
			return;
		}
		op_dlinkAddAlloc(aconf, &xline_conf_list);
		break;

	case BAN_RESV:
		aconf->host = op_strdup(mask1);
		if(IsChannelName(aconf->host))
		{
			aconf->status = CONF_RESV_CHANNEL;
			if(!validate_resv_channel(aconf))
			{
				free_conf(aconf);
				return;
			}
			add_to_resv_hash(aconf->host, aconf);
		}
		else
		{
			aconf->status = CONF_RESV_NICK;
			if(!validate_resv_nick(aconf))
			{
				free_conf(aconf);
				return;
			}
			op_dlinkAddAlloc(aconf, &resv_conf_list);
		}
		break;

	default:
		free_conf(aconf);
		break;
	}
}

/* -----------------------------------------------------------------------
 * Read / apply operations
 * --------------------------------------------------------------------- */

void
bans_db_apply_all(void)
{
	int type, rc;
	sqlite3_stmt *s;

	if(!bans_db)
		return;

	clear_out_address_conf_bans();
	clear_s_newconf_bans();

	for(type = BAN_KLINE; type < BAN_GAG; type++)
	{
		s = stmt_select[type];
		sqlite3_reset(s);

		while((rc = sqlite3_step(s)) == SQLITE_ROW)
		{
			const char *mask1    = (const char *)sqlite3_column_text(s, 0);
			const char *mask2    = (const char *)sqlite3_column_text(s, 1);
			const char *oper     = (const char *)sqlite3_column_text(s, 2);
			const char *reason   = (const char *)sqlite3_column_text(s, 3);
			bool        perm     = sqlite3_column_int(s, 4) != 0;
			time_t      expire   = (time_t)sqlite3_column_int64(s, 5);

			/* sqlite3_column_text() returns NULL for SQL NULL values;
			 * mask1 is the primary key so skip corrupt rows missing it. */
			if(mask1 == NULL)
				continue;

			apply_ban_row((ban_type)type, mask1, mask2,
			              oper, reason, perm, expire);
		}

		if(rc != SQLITE_DONE)
			ilog(L_MAIN, "bans_db: SELECT error on %s: %s",
			     ban_table[type], sqlite3_errmsg(bans_db));
	}

	check_banned_lines();
}

void
bans_db_load_gags(bans_db_gag_fn cb)
{
	sqlite3_stmt *s;
	int rc;
	time_t now;

	if(!bans_db || !cb)
		return;

	now = op_current_time();
	s   = stmt_select[BAN_GAG];
	sqlite3_reset(s);

	while((rc = sqlite3_step(s)) == SQLITE_ROW)
	{
		const char *mask1    = (const char *)sqlite3_column_text(s, 0);
		/* mask2 is unused for GAG */
		const char *oper     = (const char *)sqlite3_column_text(s, 2);
		const char *reason   = (const char *)sqlite3_column_text(s, 3);
		time_t      expire   = (time_t)sqlite3_column_int64(s, 5);

		/* sqlite3_column_text() returns NULL for SQL NULL values. */
		if(mask1 == NULL)
			continue;

		/* Drop expired gags from the database on the way out. */
		if(expire > 0 && expire <= now)
		{
			bans_db_del(BAN_GAG, mask1, NULL);
			continue;
		}

		cb(mask1, oper ? oper : "", reason ? reason : "", expire);
	}

	if(rc != SQLITE_DONE)
		ilog(L_MAIN, "bans_db: SELECT error on gag: %s",
		     sqlite3_errmsg(bans_db));
}

/* -----------------------------------------------------------------------
 * NOCHANNEL / NONICK wildcard ban load
 * --------------------------------------------------------------------- */

static void
bans_db_load_wildban(ban_type type, bans_db_wildban_fn cb)
{
	sqlite3_stmt *s;
	int rc;

	if(!bans_db || !cb || type >= BAN_TYPE_COUNT)
		return;

	s = stmt_select[type];
	sqlite3_reset(s);

	while((rc = sqlite3_step(s)) == SQLITE_ROW)
	{
		const char *pattern = (const char *)sqlite3_column_text(s, 0);
		/* mask2 is unused */
		const char *setter  = (const char *)sqlite3_column_text(s, 2);
		const char *reason  = (const char *)sqlite3_column_text(s, 3);

		/* sqlite3_column_text() returns NULL for SQL NULL values. */
		if(pattern == NULL)
			continue;

		cb(pattern, setter ? setter : "", reason ? reason : "");
	}

	if(rc != SQLITE_DONE)
		ilog(L_MAIN, "bans_db: SELECT error on %s: %s",
		     ban_table[type], sqlite3_errmsg(bans_db));
}

void
bans_db_load_nochannel(bans_db_wildban_fn cb)
{
	bans_db_load_wildban(BAN_NOCHANNEL, cb);
}

void
bans_db_load_nonick(bans_db_wildban_fn cb)
{
	bans_db_load_wildban(BAN_NONICK, cb);
}

/* -----------------------------------------------------------------------
 * bans_db_clear — remove all rows of a given type from the database.
 * --------------------------------------------------------------------- */

void
bans_db_clear(ban_type type)
{
	char sql[128];
	char *errmsg = NULL;

	if(!bans_db || type >= BAN_TYPE_COUNT)
		return;

	snprintf(sql, sizeof(sql), "DELETE FROM %s", ban_table[type]);
	if(sqlite3_exec(bans_db, sql, NULL, NULL, &errmsg) != SQLITE_OK)
	{
		ilog(L_MAIN, "bans_db: CLEAR failed for %s: %s",
		     ban_table[type], errmsg ? errmsg : "(unknown)");
		sqlite3_free(errmsg);
	}
}
