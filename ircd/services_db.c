/*
 * ircd/services_db.c — SQLite persistence layer for the Ophion services system
 *
 * Opens and manages a dedicated SQLite database (services.db) that stores
 * all NickServ accounts, ChanServ channel registrations, MemoServ messages,
 * and HostServ vhost offers.  Uses the SQLite3 amalgamation from bandb/
 * directly in-process — this is NOT the rsdb helper-process API used by bandb.
 *
 * On startup svc_db_init() creates the schema if it does not exist, then
 * loads every record into the in-memory radixtrees (svc_account_dict,
 * svc_nick_dict, svc_chanreg_dict) maintained by services_core.c.  All
 * subsequent write functions update both the in-memory store and the DB
 * atomically so the two never diverge.
 *
 * Copyright (c) 2026 Ophion development team.  GPL v2.
 */

#include "stdinc.h"
#include "hash.h"
#include "s_conf.h"
#include "ircd.h"
#include "logger.h"
#include "match.h"
#include "services.h"
#include "services_db.h"
#include "account.h"
#include "propertyset.h"
#include <sqlite3.h>

/* -------------------------------------------------------------------------
 * Module-private state
 * ---------------------------------------------------------------------- */

static sqlite3 *svc_db = NULL;

/* -------------------------------------------------------------------------
 * Schema DDL
 *
 * All tables are created with IF NOT EXISTS so this is safe to run against
 * an already-populated database (upgrade migrations are handled elsewhere).
 * ---------------------------------------------------------------------- */

static const char svc_schema[] =
    "PRAGMA foreign_keys = ON;"

    "CREATE TABLE IF NOT EXISTS svc_accounts ("
    "  name             TEXT    PRIMARY KEY COLLATE NOCASE,"
    "  passhash         TEXT    NOT NULL DEFAULT '',"
    "  email            TEXT    NOT NULL DEFAULT '',"
    "  registered_ts    INTEGER NOT NULL,"
    "  last_seen_ts     INTEGER NOT NULL DEFAULT 0,"
    "  last_seen_nick   TEXT    NOT NULL DEFAULT '',"
    "  last_seen_host   TEXT    NOT NULL DEFAULT '',"
    "  flags            INTEGER NOT NULL DEFAULT 0,"
    "  oper_block       TEXT    NOT NULL DEFAULT '',"
    "  vhost            TEXT    NOT NULL DEFAULT '',"
    "  language         TEXT    NOT NULL DEFAULT 'en'"
    ");"

    "CREATE TABLE IF NOT EXISTS svc_nicks ("
    "  nick          TEXT    PRIMARY KEY COLLATE NOCASE,"
    "  account       TEXT    NOT NULL COLLATE NOCASE"
    "                        REFERENCES svc_accounts(name) ON DELETE CASCADE,"
    "  registered_ts INTEGER NOT NULL"
    ");"

    "CREATE TABLE IF NOT EXISTS svc_certfps ("
    "  account     TEXT    NOT NULL COLLATE NOCASE"
    "              REFERENCES svc_accounts(name) ON DELETE CASCADE,"
    "  fingerprint TEXT    NOT NULL,"
    "  added_ts    INTEGER NOT NULL,"
    "  PRIMARY KEY (account, fingerprint)"
    ");"

    "CREATE TABLE IF NOT EXISTS svc_access_masks ("
    "  account  TEXT    NOT NULL COLLATE NOCASE"
    "           REFERENCES svc_accounts(name) ON DELETE CASCADE,"
    "  mask     TEXT    NOT NULL,"
    "  added_ts INTEGER NOT NULL,"
    "  PRIMARY KEY (account, mask)"
    ");"

    "CREATE TABLE IF NOT EXISTS svc_metadata ("
    "  account TEXT NOT NULL COLLATE NOCASE"
    "          REFERENCES svc_accounts(name) ON DELETE CASCADE,"
    "  key     TEXT NOT NULL,"
    "  value   TEXT NOT NULL,"
    "  PRIMARY KEY (account, key)"
    ");"

    "CREATE TABLE IF NOT EXISTS svc_chanregs ("
    "  channel       TEXT    PRIMARY KEY COLLATE NOCASE,"
    "  founder       TEXT    NOT NULL COLLATE NOCASE,"
    "  successor     TEXT    NOT NULL DEFAULT '',"
    "  registered_ts INTEGER NOT NULL,"
    "  topic         TEXT    NOT NULL DEFAULT '',"
    "  topic_setter  TEXT    NOT NULL DEFAULT '',"
    "  topic_ts      INTEGER NOT NULL DEFAULT 0,"
    "  flags         INTEGER NOT NULL DEFAULT 0,"
    "  url           TEXT    NOT NULL DEFAULT '',"
    "  description   TEXT    NOT NULL DEFAULT '',"
    "  mlock_on      INTEGER NOT NULL DEFAULT 0,"
    "  mlock_off     INTEGER NOT NULL DEFAULT 0,"
    "  mlock_limit   INTEGER NOT NULL DEFAULT 0,"
    "  mlock_key     TEXT    NOT NULL DEFAULT ''"
    ");"

    "CREATE TABLE IF NOT EXISTS svc_chanaccess ("
    "  channel TEXT    NOT NULL COLLATE NOCASE"
    "          REFERENCES svc_chanregs(channel) ON DELETE CASCADE,"
    "  entity  TEXT    NOT NULL COLLATE NOCASE,"
    "  flags   INTEGER NOT NULL DEFAULT 0,"
    "  setter  TEXT    NOT NULL DEFAULT '',"
    "  set_ts  INTEGER NOT NULL DEFAULT 0,"
    "  PRIMARY KEY (channel, entity)"
    ");"

    "CREATE TABLE IF NOT EXISTS svc_memos ("
    "  id           INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  to_account   TEXT    NOT NULL COLLATE NOCASE,"
    "  from_account TEXT    NOT NULL,"
    "  sent_ts      INTEGER NOT NULL,"
    "  read         INTEGER NOT NULL DEFAULT 0,"
    "  text         TEXT    NOT NULL"
    ");"

    "CREATE TABLE IF NOT EXISTS svc_vhost_offers ("
    "  vhost       TEXT    PRIMARY KEY,"
    "  offered_by  TEXT    NOT NULL,"
    "  offered_ts  INTEGER NOT NULL"
    ");"

    /*
     * svc_account_props — persistent IRCX PROP entries for registered accounts.
     *
     * When a user marks an account property as persistent (via
     * PROP account:name PERSIST key), that property is saved here and
     * reloaded into the in-memory Account radixtree on startup and
     * on every successful IDENTIFY.
     *
     * Foreign key cascades ensure rows are removed automatically when the
     * parent svc_accounts row is deleted (account dropped).
     */
    "CREATE TABLE IF NOT EXISTS svc_account_props ("
    "  account_name TEXT    NOT NULL COLLATE NOCASE"
    "               REFERENCES svc_accounts(name) ON DELETE CASCADE,"
    "  prop_name    TEXT    NOT NULL,"
    "  prop_value   TEXT    NOT NULL DEFAULT '',"
    "  set_at       INTEGER NOT NULL DEFAULT 0,"
    "  setter       TEXT    NOT NULL DEFAULT '',"
    "  PRIMARY KEY (account_name, prop_name)"
    ");"

    /*
     * Secondary indexes — not created by the initial table DDL because the
     * tables only declare their PRIMARY KEY constraints.  These four indexes
     * cover the most common non-PK lookup patterns:
     *
     *   svc_nicks.account      — startup bulk-load "all nicks for account X"
     *   svc_certfps.fingerprint — SASL EXTERNAL cert lookup by raw fingerprint
     *   svc_memos.to_account    — MemoServ "get all memos for account X"
     *   svc_chanaccess.entity   — "all channels where entity has access"
     *
     * Without these, each such query does a full table scan; with them the
     * queries become single B-tree lookups — O(log n) instead of O(n).
     */
    "CREATE INDEX IF NOT EXISTS idx_svc_nicks_account"
    "    ON svc_nicks(account);"
    "CREATE INDEX IF NOT EXISTS idx_svc_certfps_fp"
    "    ON svc_certfps(fingerprint);"
    "CREATE INDEX IF NOT EXISTS idx_svc_memos_to_account"
    "    ON svc_memos(to_account);"
    "CREATE INDEX IF NOT EXISTS idx_svc_chanaccess_entity"
    "    ON svc_chanaccess(entity);"
    "CREATE INDEX IF NOT EXISTS idx_svc_account_props_account"
    "    ON svc_account_props(account_name);";

/* -------------------------------------------------------------------------
 * Internal helpers
 * ---------------------------------------------------------------------- */

/*
 * db_exec — run a single-statement SQL string with no bound parameters.
 * Logs a warning and returns false on failure.
 */
static bool
db_exec(const char *sql)
{
	char *errmsg = NULL;

	 if (sqlite3_exec(svc_db, sql, NULL, NULL, &errmsg) != SQLITE_OK)
	{
		ilog(L_MAIN, "services_db: sqlite3_exec error: %s (sql: %.80s)",
		     errmsg ? errmsg : "(null)", sql);
		sqlite3_free(errmsg);
		return false;
	}
	return true;
}

/* -------------------------------------------------------------------------
 * svc_db_init / svc_db_shutdown
 * ---------------------------------------------------------------------- */

bool
svc_db_init(const char *path)
{
	const char *db_path = (path && *path) ? path : services.db_path;

	/* Ensure the parent directory exists before handing the path to SQLite.
	 * SQLite's SQLITE_OPEN_CREATE creates the database *file* but not any
	 * missing parent directories, returning SQLITE_CANTOPEN if the directory
	 * is absent.  A single mkdir() is enough — the etc/ directory should
	 * already exist (ircd.conf lives there); this handles the first-start
	 * case where services.db has not been created yet.
	 */
	{
		char dir[PATH_MAX];
		op_strlcpy(dir, db_path, sizeof(dir));
		char *slash = strrchr(dir, '/');
		 if (slash && slash != dir)
		{
			*slash = '\0';
			 if (mkdir(dir, 0750) != 0 && errno != EEXIST)
				ilog(L_MAIN, "services_db: warning: mkdir('%s'): %s",
				     dir, strerror(errno));
		}
	}

	/*
	 * SQLITE_OPEN_NOMUTEX — the IRCd is single-threaded; SQLite's default
	 * "serialised" threading model adds a pthread_mutex_lock/unlock pair
	 * around every API call.  NOMUTEX selects the "multi-thread" mode which
	 * skips those locks when only one thread uses each connection, cutting
	 * syscall overhead on every DB operation.
	 */
	 if (sqlite3_open_v2(db_path, &svc_db,
	                   SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
	                   SQLITE_OPEN_NOMUTEX,
	                   NULL) != SQLITE_OK)
	{
		ilog(L_MAIN, "services_db: cannot open database '%s': %s",
		     db_path, sqlite3_errmsg(svc_db));
		sqlite3_close(svc_db);
		svc_db = NULL;
		return false;
	}

	/* WAL mode: better write throughput; allows concurrent readers (e.g. backup tools) */
	sqlite3_exec(svc_db, "PRAGMA journal_mode = WAL;", NULL, NULL, NULL);
	sqlite3_exec(svc_db, "PRAGMA synchronous = NORMAL;", NULL, NULL, NULL);
	sqlite3_exec(svc_db, "PRAGMA foreign_keys = ON;", NULL, NULL, NULL);
	/*
	 * cache_size = -65536  →  64 MB page cache.
	 *   Keeps hot account and channel pages in RAM; the default 2 MB fills
	 *   up quickly on networks with tens of thousands of registrations.
	 *   Negative value is interpreted as kibibytes by SQLite.
	 *
	 * mmap_size = 134217728  →  128 MB memory-mapped I/O.
	 *   On Linux and BSD, SQLite maps this many bytes of the database file
	 *   into the process address space.  Reads from the mapped region go
	 *   directly from the kernel page cache to SQLite's btree without an
	 *   extra memcpy(), halving read latency for cold-cache startup loads.
	 *
	 * temp_store = MEMORY  →  all temporary tables go to RAM.
	 *   SQLite creates temp tables for complex JOINs and sorts; putting
	 *   them in memory eliminates /tmp file I/O entirely.
	 *
	 * busy_timeout = 5000  →  retry WAL locks for up to 5 seconds.
	 *   Prevents SQLITE_BUSY failures if a concurrent reader (e.g. a
	 *   backup tool) holds the WAL read lock during startup.
	 */
	sqlite3_exec(svc_db, "PRAGMA cache_size   = -65536;",    NULL, NULL, NULL);
	sqlite3_exec(svc_db, "PRAGMA mmap_size    = 134217728;", NULL, NULL, NULL);
	sqlite3_exec(svc_db, "PRAGMA temp_store   = MEMORY;",    NULL, NULL, NULL);
	sqlite3_exec(svc_db, "PRAGMA busy_timeout = 5000;",      NULL, NULL, NULL);

	/* Create schema if needed */
	char *errmsg = NULL;
	 if (sqlite3_exec(svc_db, svc_schema, NULL, NULL, &errmsg) != SQLITE_OK)
	{
		ilog(L_MAIN, "services_db: schema creation failed: %s",
		     errmsg ? errmsg : "(null)");
		sqlite3_free(errmsg);
		sqlite3_close(svc_db);
		svc_db = NULL;
		return false;
	}

	ilog(L_MAIN, "services_db: opened database '%s'", db_path);

	 if (!svc_db_account_load_all())
	{
		ilog(L_MAIN, "services_db: account load failed");
		return false;
	}

	 if (!svc_db_chanreg_load_all())
	{
		ilog(L_MAIN, "services_db: chanreg load failed");
		return false;
	}

	return true;
}

void
svc_db_shutdown(void)
{
	 if (svc_db == NULL)
		return;

	sqlite3_close(svc_db);
	svc_db = NULL;
	ilog(L_MAIN, "services_db: database closed");
}

/* -------------------------------------------------------------------------
 * Account persistence
 * ---------------------------------------------------------------------- */

bool
svc_db_account_load_all(void)
{
	static const char sql[] =
	    "SELECT name, passhash, email, registered_ts, last_seen_ts,"
	    "       last_seen_nick, last_seen_host, flags, oper_block,"
	    "       vhost, language"
	    "  FROM svc_accounts;";

	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
	{
		ilog(L_MAIN, "services_db: account_load_all prepare: %s",
		     sqlite3_errmsg(svc_db));
		return false;
	}

	int loaded = 0;
	 while (sqlite3_step(stmt) == SQLITE_ROW)
	{
		/* sqlite3_column_text() can return NULL on SQLITE_NOMEM even for
		 * NOT NULL columns.  Extract required fields before allocation
		 * so we can skip the row cleanly without leaking memory. */
		const char *col_name     = (const char *)sqlite3_column_text(stmt, 0);
		const char *col_passhash = (const char *)sqlite3_column_text(stmt, 1);
		const char *col_email    = (const char *)sqlite3_column_text(stmt, 2);
		if (col_name == NULL || col_passhash == NULL || col_email == NULL)
			continue;

		const char *col_lsnick = (const char *)sqlite3_column_text(stmt, 5);
		const char *col_lshost = (const char *)sqlite3_column_text(stmt, 6);
		const char *col_oper   = (const char *)sqlite3_column_text(stmt, 8);
		const char *col_vhost  = (const char *)sqlite3_column_text(stmt, 9);
		const char *col_lang   = (const char *)sqlite3_column_text(stmt, 10);

		struct svc_account *acct = op_malloc(sizeof *acct);

		op_strlcpy(acct->name,     col_name,     sizeof acct->name);
		op_strlcpy(acct->passhash, col_passhash, sizeof acct->passhash);
		op_strlcpy(acct->email,    col_email,    sizeof acct->email);
		acct->registered_ts = (time_t)sqlite3_column_int64(stmt, 3);
		acct->last_seen_ts  = (time_t)sqlite3_column_int64(stmt, 4);
		op_strlcpy(acct->last_seen_nick, col_lsnick ? col_lsnick : "",
		           sizeof acct->last_seen_nick);
		op_strlcpy(acct->last_seen_host, col_lshost ? col_lshost : "",
		           sizeof acct->last_seen_host);
		acct->flags = (uint32_t)sqlite3_column_int64(stmt, 7);
		op_strlcpy(acct->oper_block, col_oper  ? col_oper  : "",
		           sizeof acct->oper_block);
		op_strlcpy(acct->vhost,      col_vhost ? col_vhost : "",
		           sizeof acct->vhost);
		op_strlcpy(acct->language,   col_lang  ? col_lang  : "",
		           sizeof acct->language);
		acct->dirty = false;

		op_radixtree_add(svc_account_dict, acct->name, acct);
		loaded++;
	}
	sqlite3_finalize(stmt);

	/* Load nicks */
	{
		static const char nick_sql[] =
		    "SELECT nick, account, registered_ts FROM svc_nicks;";
		sqlite3_stmt *ns;
		 if (sqlite3_prepare_v2(svc_db, nick_sql, -1, &ns, NULL) == SQLITE_OK)
		{
			 while (sqlite3_step(ns) == SQLITE_ROW)
			{
				const char *nk =
				    (const char *)sqlite3_column_text(ns, 0);
				const char *an =
				    (const char *)sqlite3_column_text(ns, 1);
				time_t rts = (time_t)sqlite3_column_int64(ns, 2);

				if (nk == NULL || an == NULL)
					continue;

				struct svc_account *acct =
				    op_radixtree_retrieve(svc_account_dict, an);
				 if (acct == NULL)
					continue;

				struct svc_nick *sn = op_malloc(sizeof *sn);
				op_strlcpy(sn->nick, nk, sizeof sn->nick);
				op_strlcpy(sn->account, an, sizeof sn->account);
				sn->registered_ts = rts;

				op_dlinkAdd(sn, &sn->node, &acct->nicks);
				op_radixtree_add(svc_nick_dict, sn->nick, sn);
			}
			sqlite3_finalize(ns);
		}
	}

	/* Load certfps */
	{
		static const char cfp_sql[] =
		    "SELECT account, fingerprint, added_ts FROM svc_certfps;";
		sqlite3_stmt *cs;
		 if (sqlite3_prepare_v2(svc_db, cfp_sql, -1, &cs, NULL) == SQLITE_OK)
		{
			 while (sqlite3_step(cs) == SQLITE_ROW)
			{
				const char *an =
				    (const char *)sqlite3_column_text(cs, 0);
				const char *fp =
				    (const char *)sqlite3_column_text(cs, 1);
				time_t ats = (time_t)sqlite3_column_int64(cs, 2);

				if (an == NULL || fp == NULL)
					continue;

				struct svc_account *acct =
				    op_radixtree_retrieve(svc_account_dict, an);
				 if (acct == NULL)
					continue;

				struct svc_certfp *scf = op_malloc(sizeof *scf);
				op_strlcpy(scf->fingerprint, fp,
				           sizeof scf->fingerprint);
				scf->added_ts = ats;

				op_dlinkAdd(scf, &scf->node, &acct->certfps);
				/* Populate secondary O(1) certfp → account index */
				 if (svc_certfp_dict != NULL)
					op_radixtree_add(svc_certfp_dict,
					                 scf->fingerprint, acct);
			}
			sqlite3_finalize(cs);
		}
	}

	/* Load access masks */
	{
		static const char am_sql[] =
		    "SELECT account, mask, added_ts FROM svc_access_masks;";
		sqlite3_stmt *as;
		 if (sqlite3_prepare_v2(svc_db, am_sql, -1, &as, NULL) == SQLITE_OK)
		{
			 while (sqlite3_step(as) == SQLITE_ROW)
			{
				const char *an =
				    (const char *)sqlite3_column_text(as, 0);
				const char *mk =
				    (const char *)sqlite3_column_text(as, 1);
				time_t ats = (time_t)sqlite3_column_int64(as, 2);

				if (an == NULL || mk == NULL)
					continue;

				struct svc_account *acct =
				    op_radixtree_retrieve(svc_account_dict, an);
				 if (acct == NULL)
					continue;

				struct svc_accessmask *sam =
				    op_malloc(sizeof *sam);
				op_strlcpy(sam->mask, mk, sizeof sam->mask);
				sam->added_ts = ats;

				op_dlinkAdd(sam, &sam->node,
				            &acct->access_masks);
			}
			sqlite3_finalize(as);
		}
	}

	/* Load persistent account PROP entries into the IRCX account_dict.
	 *
	 * These are user-marked persistent properties (set via PROP PERSIST).
	 * We populate the in-memory Account objects so that the properties are
	 * available for burst to linking servers before any user identifies.
	 *
	 * We only add properties that are NOT already present in the Account's
	 * prop_list; if an account was already populated (e.g. by a previous
	 * TPROP burst replayed from a core dump), the network version wins.
	 */
	{
		static const char prop_sql[] =
		    "SELECT account_name, prop_name, prop_value, set_at, setter"
		    "  FROM svc_account_props"
		    " ORDER BY account_name, prop_name;";
		sqlite3_stmt *ps;
		 if (sqlite3_prepare_v2(svc_db, prop_sql, -1, &ps, NULL) == SQLITE_OK)
		{
			 while (sqlite3_step(ps) == SQLITE_ROW)
			{
				const char *an  = (const char *)sqlite3_column_text(ps, 0);
				const char *pn  = (const char *)sqlite3_column_text(ps, 1);
				const char *pv  = (const char *)sqlite3_column_text(ps, 2);
				time_t set_at   = (time_t)sqlite3_column_int64(ps, 3);
				const char *stt = (const char *)sqlite3_column_text(ps, 4);

				/* sqlite3_column_text() returns NULL for SQL NULL values;
				 * guard required keys before passing to tree lookups. */
				 if (an == NULL || pn == NULL)
					continue;

				bool new_acct = false;
				struct Account *acct = account_find(an, true, &new_acct);
				 if (acct == NULL)
					continue;

				/* Skip if a fresher in-memory copy already exists */
				 if (propertyset_find(&acct->prop_list, pn) != NULL)
					continue;

				struct Property *prop =
				    propertyset_add_raw(&acct->prop_list, pn, pv, stt, set_at);
				 if (prop != NULL)
					prop->persistent = true;
			}
			sqlite3_finalize(ps);
		}
	}

	ilog(L_MAIN, "services_db: loaded %d accounts", loaded);
	return true;
}

bool
svc_db_account_save(struct svc_account *acct)
{
	 if (svc_db == NULL || acct == NULL)
		return false;

	db_exec("BEGIN TRANSACTION;");

	/* Upsert the account row */
	{
		static const char sql[] =
		    "INSERT OR REPLACE INTO svc_accounts"
		    "  (name, passhash, email, registered_ts, last_seen_ts,"
		    "   last_seen_nick, last_seen_host, flags, oper_block,"
		    "   vhost, language)"
		    "  VALUES (?,?,?,?,?,?,?,?,?,?,?);";
		sqlite3_stmt *stmt;
		 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		{
			db_exec("ROLLBACK;");
			return false;
		}
		sqlite3_bind_text (stmt,  1, acct->name,           -1, SQLITE_STATIC);
		sqlite3_bind_text (stmt,  2, acct->passhash,       -1, SQLITE_STATIC);
		sqlite3_bind_text (stmt,  3, acct->email,          -1, SQLITE_STATIC);
		sqlite3_bind_int64(stmt,  4, (sqlite3_int64)acct->registered_ts);
		sqlite3_bind_int64(stmt,  5, (sqlite3_int64)acct->last_seen_ts);
		sqlite3_bind_text (stmt,  6, acct->last_seen_nick, -1, SQLITE_STATIC);
		sqlite3_bind_text (stmt,  7, acct->last_seen_host, -1, SQLITE_STATIC);
		sqlite3_bind_int64(stmt,  8, (sqlite3_int64)acct->flags);
		sqlite3_bind_text (stmt,  9, acct->oper_block,     -1, SQLITE_STATIC);
		sqlite3_bind_text (stmt, 10, acct->vhost,          -1, SQLITE_STATIC);
		sqlite3_bind_text (stmt, 11, acct->language,       -1, SQLITE_STATIC);

		int rc = sqlite3_step(stmt);
		sqlite3_finalize(stmt);
		 if (rc != SQLITE_DONE)
		{
			ilog(L_MAIN, "services_db: account_save step: %s",
			     sqlite3_errmsg(svc_db));
			db_exec("ROLLBACK;");
			return false;
		}
	}

	/* Re-sync nicks: delete existing rows then re-insert current list */
	{
		static const char del_sql[] =
		    "DELETE FROM svc_nicks WHERE account = ?;";
		sqlite3_stmt *ds;
		 if (sqlite3_prepare_v2(svc_db, del_sql, -1, &ds, NULL) == SQLITE_OK)
		{
			sqlite3_bind_text(ds, 1, acct->name, -1, SQLITE_STATIC);
			int drc = sqlite3_step(ds);
			sqlite3_finalize(ds);
			 if (drc != SQLITE_DONE)
			{
				ilog(L_MAIN, "services_db: account_save nicks delete: %s",
				     sqlite3_errmsg(svc_db));
				db_exec("ROLLBACK;");
				return false;
			}
		}

		static const char ins_sql[] =
		    "INSERT OR REPLACE INTO svc_nicks"
		    "  (nick, account, registered_ts) VALUES (?,?,?);";
		op_dlink_node *ptr;
		OP_DLINK_FOREACH(ptr, acct->nicks.head)
		{
			struct svc_nick *sn = ptr->data;
			sqlite3_stmt *is;
			 if (sqlite3_prepare_v2(svc_db, ins_sql, -1, &is,
			                      NULL) == SQLITE_OK)
			{
				sqlite3_bind_text (is, 1, sn->nick,    -1,
				                   SQLITE_STATIC);
				sqlite3_bind_text (is, 2, acct->name,  -1,
				                   SQLITE_STATIC);
				sqlite3_bind_int64(is, 3,
				    (sqlite3_int64)sn->registered_ts);
				sqlite3_step(is);
				sqlite3_finalize(is);
			}
		}
	}

	/* Re-sync certfps */
	{
		static const char del_sql[] =
		    "DELETE FROM svc_certfps WHERE account = ?;";
		sqlite3_stmt *ds;
		 if (sqlite3_prepare_v2(svc_db, del_sql, -1, &ds, NULL) == SQLITE_OK)
		{
			sqlite3_bind_text(ds, 1, acct->name, -1, SQLITE_STATIC);
			int drc = sqlite3_step(ds);
			sqlite3_finalize(ds);
			 if (drc != SQLITE_DONE)
			{
				ilog(L_MAIN, "services_db: account_save certfps delete: %s",
				     sqlite3_errmsg(svc_db));
				db_exec("ROLLBACK;");
				return false;
			}
		}

		static const char ins_sql[] =
		    "INSERT OR REPLACE INTO svc_certfps"
		    "  (account, fingerprint, added_ts) VALUES (?,?,?);";
		op_dlink_node *ptr;
		OP_DLINK_FOREACH(ptr, acct->certfps.head)
		{
			struct svc_certfp *scf = ptr->data;
			sqlite3_stmt *is;
			 if (sqlite3_prepare_v2(svc_db, ins_sql, -1, &is,
			                      NULL) == SQLITE_OK)
			{
				sqlite3_bind_text (is, 1, acct->name,       -1,
				                   SQLITE_STATIC);
				sqlite3_bind_text (is, 2, scf->fingerprint, -1,
				                   SQLITE_STATIC);
				sqlite3_bind_int64(is, 3,
				    (sqlite3_int64)scf->added_ts);
				sqlite3_step(is);
				sqlite3_finalize(is);
			}
		}
	}

	/* Re-sync access masks */
	{
		static const char del_sql[] =
		    "DELETE FROM svc_access_masks WHERE account = ?;";
		sqlite3_stmt *ds;
		 if (sqlite3_prepare_v2(svc_db, del_sql, -1, &ds, NULL) == SQLITE_OK)
		{
			sqlite3_bind_text(ds, 1, acct->name, -1, SQLITE_STATIC);
			int drc = sqlite3_step(ds);
			sqlite3_finalize(ds);
			 if (drc != SQLITE_DONE)
			{
				ilog(L_MAIN, "services_db: account_save access_masks delete: %s",
				     sqlite3_errmsg(svc_db));
				db_exec("ROLLBACK;");
				return false;
			}
		}

		static const char ins_sql[] =
		    "INSERT OR REPLACE INTO svc_access_masks"
		    "  (account, mask, added_ts) VALUES (?,?,?);";
		op_dlink_node *ptr;
		OP_DLINK_FOREACH(ptr, acct->access_masks.head)
		{
			struct svc_accessmask *sam = ptr->data;
			sqlite3_stmt *is;
			 if (sqlite3_prepare_v2(svc_db, ins_sql, -1, &is,
			                      NULL) == SQLITE_OK)
			{
				sqlite3_bind_text (is, 1, acct->name, -1,
				                   SQLITE_STATIC);
				sqlite3_bind_text (is, 2, sam->mask,  -1,
				                   SQLITE_STATIC);
				sqlite3_bind_int64(is, 3,
				    (sqlite3_int64)sam->added_ts);
				sqlite3_step(is);
				sqlite3_finalize(is);
			}
		}
	}

	db_exec("COMMIT;");
	/*
	 * In SPLIT mode (hub unreachable) keep dirty=true so the reconnect
	 * handler in ms_svcsburst() can re-sync this record to the hub.
	 * In all other modes a successful save means the record is clean.
	 */
	 if (services.mode == SVCS_MODE_SPLIT) {
		 if (!acct->dirty)
			services.dirty_count++;
		acct->dirty = true;
	} else {
		acct->dirty = false;
	}
	return true;
}

bool
svc_db_account_delete(const char *name)
{
	 if (svc_db == NULL || name == NULL)
		return false;

	/* Cascade via foreign keys handles nicks/certfps/access_masks/metadata */
	static const char sql[] =
	    "DELETE FROM svc_accounts WHERE name = ?;";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;
	sqlite3_bind_text(stmt, 1, name, -1, SQLITE_STATIC);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);

	 if (rc != SQLITE_DONE)
	{
		ilog(L_MAIN, "services_db: account_delete: %s",
		     sqlite3_errmsg(svc_db));
		return false;
	}

	/* Remove from in-memory dict */
	struct svc_account *acct = op_radixtree_delete(svc_account_dict, name);
	 if (acct != NULL)
	{
		/* Remove grouped nicks from svc_nick_dict */
		op_dlink_node *ptr, *nptr;
		OP_DLINK_FOREACH_SAFE(ptr, nptr, acct->nicks.head)
		{
			struct svc_nick *sn = ptr->data;
			op_radixtree_delete(svc_nick_dict, sn->nick);
		}
		svc_account_free(acct);
	}
	return true;
}

bool
svc_db_account_update_lastseen(struct svc_account *acct)
{
	 if (svc_db == NULL || acct == NULL)
		return false;

	static const char sql[] =
	    "UPDATE svc_accounts"
	    "   SET last_seen_ts = ?, last_seen_nick = ?, last_seen_host = ?"
	    " WHERE name = ?;";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;
	sqlite3_bind_int64(stmt, 1, (sqlite3_int64)acct->last_seen_ts);
	sqlite3_bind_text (stmt, 2, acct->last_seen_nick, -1, SQLITE_STATIC);
	sqlite3_bind_text (stmt, 3, acct->last_seen_host, -1, SQLITE_STATIC);
	sqlite3_bind_text (stmt, 4, acct->name,           -1, SQLITE_STATIC);

	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	return (rc == SQLITE_DONE);
}

/* -------------------------------------------------------------------------
 * Nick persistence
 * ---------------------------------------------------------------------- */

bool
svc_db_nick_add(const char *nick, const char *account_name)
{
	 if (svc_db == NULL || nick == NULL || account_name == NULL)
		return false;

	struct svc_account *acct =
	    op_radixtree_retrieve(svc_account_dict, account_name);
	 if (acct == NULL)
		return false;

	static const char sql[] =
	    "INSERT INTO svc_nicks (nick, account, registered_ts) VALUES (?,?,?);";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;

	time_t now = op_current_time();
	sqlite3_bind_text (stmt, 1, nick,         -1, SQLITE_STATIC);
	sqlite3_bind_text (stmt, 2, account_name, -1, SQLITE_STATIC);
	sqlite3_bind_int64(stmt, 3, (sqlite3_int64)now);

	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	 if (rc != SQLITE_DONE)
	{
		ilog(L_MAIN, "services_db: nick_add: %s", sqlite3_errmsg(svc_db));
		return false;
	}

	struct svc_nick *sn = op_malloc(sizeof *sn);
	op_strlcpy(sn->nick, nick, sizeof sn->nick);
	op_strlcpy(sn->account, account_name, sizeof sn->account);
	sn->registered_ts = now;

	op_dlinkAdd(sn, &sn->node, &acct->nicks);
	op_radixtree_add(svc_nick_dict, sn->nick, sn);
	return true;
}

bool
svc_db_nick_delete(const char *nick)
{
	 if (svc_db == NULL || nick == NULL)
		return false;

	static const char sql[] = "DELETE FROM svc_nicks WHERE nick = ?;";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;
	sqlite3_bind_text(stmt, 1, nick, -1, SQLITE_STATIC);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	 if (rc != SQLITE_DONE)
		return false;

	struct svc_nick *sn = op_radixtree_delete(svc_nick_dict, nick);
	 if (sn != NULL)
	{
		struct svc_account *acct =
		    op_radixtree_retrieve(svc_account_dict, sn->account);
		 if (acct != NULL)
			op_dlinkDelete(&sn->node, &acct->nicks);
		op_free(sn);
	}
	return true;
}

/* -------------------------------------------------------------------------
 * Certificate fingerprint persistence
 * ---------------------------------------------------------------------- */

bool
svc_db_certfp_add(const char *account_name, const char *certfp)
{
	 if (svc_db == NULL || account_name == NULL || certfp == NULL)
		return false;

	struct svc_account *acct =
	    op_radixtree_retrieve(svc_account_dict, account_name);
	 if (acct == NULL)
		return false;

	static const char sql[] =
	    "INSERT INTO svc_certfps (account, fingerprint, added_ts)"
	    "  VALUES (?,?,?);";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;

	time_t now = op_current_time();
	sqlite3_bind_text (stmt, 1, account_name, -1, SQLITE_STATIC);
	sqlite3_bind_text (stmt, 2, certfp,       -1, SQLITE_STATIC);
	sqlite3_bind_int64(stmt, 3, (sqlite3_int64)now);

	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	 if (rc != SQLITE_DONE)
	{
		ilog(L_MAIN, "services_db: certfp_add: %s",
		     sqlite3_errmsg(svc_db));
		return false;
	}

	struct svc_certfp *scf = op_malloc(sizeof *scf);
	op_strlcpy(scf->fingerprint, certfp, sizeof scf->fingerprint);
	scf->added_ts = now;
	op_dlinkAdd(scf, &scf->node, &acct->certfps);
	/* Keep secondary O(1) certfp → account index in sync */
	 if (svc_certfp_dict != NULL)
		op_radixtree_add(svc_certfp_dict, scf->fingerprint, acct);
	return true;
}

bool
svc_db_certfp_delete(const char *account_name, const char *certfp)
{
	 if (svc_db == NULL || account_name == NULL || certfp == NULL)
		return false;

	static const char sql[] =
	    "DELETE FROM svc_certfps WHERE account = ? AND fingerprint = ?;";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;
	sqlite3_bind_text(stmt, 1, account_name, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, certfp,       -1, SQLITE_STATIC);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	 if (rc != SQLITE_DONE)
		return false;

	struct svc_account *acct =
	    op_radixtree_retrieve(svc_account_dict, account_name);
	 if (acct == NULL)
		return true; /* already gone from memory */

	op_dlink_node *ptr, *nptr;
	OP_DLINK_FOREACH_SAFE(ptr, nptr, acct->certfps.head)
	{
		struct svc_certfp *scf = ptr->data;
		 if (op_strcasecmp(scf->fingerprint, certfp) == 0)
		{
			/* Keep secondary O(1) certfp → account index in sync */
			 if (svc_certfp_dict != NULL)
				op_radixtree_delete(svc_certfp_dict,
				                    scf->fingerprint);
			op_dlinkDelete(ptr, &acct->certfps);
			op_free(scf);
			break;
		}
	}
	return true;
}

/* -------------------------------------------------------------------------
 * Channel registration persistence
 * ---------------------------------------------------------------------- */

bool
svc_db_chanreg_load_all(void)
{
	static const char sql[] =
	    "SELECT channel, founder, successor, registered_ts, topic,"
	    "       topic_setter, topic_ts, flags, url, description,"
	    "       mlock_on, mlock_off, mlock_limit, mlock_key"
	    "  FROM svc_chanregs;";

	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
	{
		ilog(L_MAIN, "services_db: chanreg_load_all prepare: %s",
		     sqlite3_errmsg(svc_db));
		return false;
	}

	int loaded = 0;
	 while (sqlite3_step(stmt) == SQLITE_ROW)
	{
		const char *col_channel   = (const char *)sqlite3_column_text(stmt, 0);
		const char *col_founder   = (const char *)sqlite3_column_text(stmt, 1);
		if (col_channel == NULL || col_founder == NULL)
			continue;

		const char *col_successor    = (const char *)sqlite3_column_text(stmt, 2);
		const char *col_topic        = (const char *)sqlite3_column_text(stmt, 4);
		const char *col_topic_setter = (const char *)sqlite3_column_text(stmt, 5);
		const char *col_url          = (const char *)sqlite3_column_text(stmt, 8);
		const char *col_description  = (const char *)sqlite3_column_text(stmt, 9);
		const char *col_mlock_key    = (const char *)sqlite3_column_text(stmt, 13);

		struct svc_chanreg *reg = op_malloc(sizeof *reg);

		op_strlcpy(reg->channel,   col_channel,            sizeof reg->channel);
		op_strlcpy(reg->founder,   col_founder,            sizeof reg->founder);
		op_strlcpy(reg->successor, col_successor ? col_successor : "",
		           sizeof reg->successor);
		reg->registered_ts = (time_t)sqlite3_column_int64(stmt, 3);
		op_strlcpy(reg->topic,        col_topic        ? col_topic        : "",
		           sizeof reg->topic);
		op_strlcpy(reg->topic_setter, col_topic_setter ? col_topic_setter : "",
		           sizeof reg->topic_setter);
		reg->topic_ts   = (time_t)sqlite3_column_int64(stmt, 6);
		reg->flags      = (uint32_t)sqlite3_column_int64(stmt, 7);
		op_strlcpy(reg->url,         col_url         ? col_url         : "",
		           sizeof reg->url);
		op_strlcpy(reg->description, col_description ? col_description : "",
		           sizeof reg->description);
		reg->mlock_on    = (uint32_t)sqlite3_column_int64(stmt, 10);
		reg->mlock_off   = (uint32_t)sqlite3_column_int64(stmt, 11);
		reg->mlock_limit = (int)sqlite3_column_int(stmt, 12);
		op_strlcpy(reg->mlock_key, col_mlock_key ? col_mlock_key : "",
		           sizeof reg->mlock_key);
		reg->dirty = false;

		op_radixtree_add(svc_chanreg_dict, reg->channel, reg);
		loaded++;
	}
	sqlite3_finalize(stmt);

	/* Load channel access entries */
	{
		static const char ca_sql[] =
		    "SELECT channel, entity, flags, setter, set_ts"
		    "  FROM svc_chanaccess;";
		sqlite3_stmt *cas;
		 if (sqlite3_prepare_v2(svc_db, ca_sql, -1, &cas, NULL) == SQLITE_OK)
		{
			 while (sqlite3_step(cas) == SQLITE_ROW)
			{
				const char *ch =
				    (const char *)sqlite3_column_text(cas, 0);
				const char *entity =
				    (const char *)sqlite3_column_text(cas, 1);
				const char *setter =
				    (const char *)sqlite3_column_text(cas, 3);

				if (ch == NULL || entity == NULL)
					continue;

				struct svc_chanreg *reg =
				    op_radixtree_retrieve(svc_chanreg_dict, ch);
				 if (reg == NULL)
					continue;

				struct svc_chanaccess *ca =
				    op_malloc(sizeof *ca);

				op_strlcpy(ca->entity, entity, sizeof ca->entity);
				ca->flags  = (uint32_t)sqlite3_column_int64(cas, 2);
				op_strlcpy(ca->setter, setter ? setter : "",
				           sizeof ca->setter);
				ca->set_ts = (time_t)sqlite3_column_int64(cas, 4);

				op_dlinkAdd(ca, &ca->node, &reg->access);
			}
			sqlite3_finalize(cas);
		}
	}

	ilog(L_MAIN, "services_db: loaded %d channel registrations", loaded);
	return true;
}

bool
svc_db_chanreg_save(struct svc_chanreg *reg)
{
	 if (svc_db == NULL || reg == NULL)
		return false;

	db_exec("BEGIN TRANSACTION;");

	{
		static const char sql[] =
		    "INSERT OR REPLACE INTO svc_chanregs"
		    "  (channel, founder, successor, registered_ts, topic,"
		    "   topic_setter, topic_ts, flags, url, description,"
		    "   mlock_on, mlock_off, mlock_limit, mlock_key)"
		    "  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?);";
		sqlite3_stmt *stmt;
		 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		{
			db_exec("ROLLBACK;");
			return false;
		}
		sqlite3_bind_text (stmt,  1, reg->channel,      -1, SQLITE_STATIC);
		sqlite3_bind_text (stmt,  2, reg->founder,      -1, SQLITE_STATIC);
		sqlite3_bind_text (stmt,  3, reg->successor,    -1, SQLITE_STATIC);
		sqlite3_bind_int64(stmt,  4, (sqlite3_int64)reg->registered_ts);
		sqlite3_bind_text (stmt,  5, reg->topic,        -1, SQLITE_STATIC);
		sqlite3_bind_text (stmt,  6, reg->topic_setter, -1, SQLITE_STATIC);
		sqlite3_bind_int64(stmt,  7, (sqlite3_int64)reg->topic_ts);
		sqlite3_bind_int64(stmt,  8, (sqlite3_int64)reg->flags);
		sqlite3_bind_text (stmt,  9, reg->url,          -1, SQLITE_STATIC);
		sqlite3_bind_text (stmt, 10, reg->description,  -1, SQLITE_STATIC);
		sqlite3_bind_int64(stmt, 11, (sqlite3_int64)reg->mlock_on);
		sqlite3_bind_int64(stmt, 12, (sqlite3_int64)reg->mlock_off);
		sqlite3_bind_int  (stmt, 13, reg->mlock_limit);
		sqlite3_bind_text (stmt, 14, reg->mlock_key,    -1, SQLITE_STATIC);

		int rc = sqlite3_step(stmt);
		sqlite3_finalize(stmt);
		 if (rc != SQLITE_DONE)
		{
			ilog(L_MAIN, "services_db: chanreg_save: %s",
			     sqlite3_errmsg(svc_db));
			db_exec("ROLLBACK;");
			return false;
		}
	}

	/* Re-sync access list */
	{
		static const char del_sql[] =
		    "DELETE FROM svc_chanaccess WHERE channel = ?;";
		sqlite3_stmt *ds;
		 if (sqlite3_prepare_v2(svc_db, del_sql, -1, &ds, NULL) == SQLITE_OK)
		{
			sqlite3_bind_text(ds, 1, reg->channel, -1, SQLITE_STATIC);
			int drc = sqlite3_step(ds);
			sqlite3_finalize(ds);
			 if (drc != SQLITE_DONE)
			{
				ilog(L_MAIN, "services_db: chanreg_save access delete: %s",
				     sqlite3_errmsg(svc_db));
				db_exec("ROLLBACK;");
				return false;
			}
		}

		static const char ins_sql[] =
		    "INSERT OR REPLACE INTO svc_chanaccess"
		    "  (channel, entity, flags, setter, set_ts)"
		    "  VALUES (?,?,?,?,?);";
		op_dlink_node *ptr;
		OP_DLINK_FOREACH(ptr, reg->access.head)
		{
			struct svc_chanaccess *ca = ptr->data;
			sqlite3_stmt *is;
			 if (sqlite3_prepare_v2(svc_db, ins_sql, -1, &is,
			                      NULL) == SQLITE_OK)
			{
				sqlite3_bind_text (is, 1, reg->channel, -1,
				                   SQLITE_STATIC);
				sqlite3_bind_text (is, 2, ca->entity,   -1,
				                   SQLITE_STATIC);
				sqlite3_bind_int64(is, 3,
				    (sqlite3_int64)ca->flags);
				sqlite3_bind_text (is, 4, ca->setter,   -1,
				                   SQLITE_STATIC);
				sqlite3_bind_int64(is, 5,
				    (sqlite3_int64)ca->set_ts);
				int irc = sqlite3_step(is);
				sqlite3_finalize(is);
				 if (irc != SQLITE_DONE)
				{
					ilog(L_MAIN, "services_db: chanreg_save "
					     "chanaccess insert: %s",
					     sqlite3_errmsg(svc_db));
					db_exec("ROLLBACK;");
					return false;
				}
			}
		}
	}

	db_exec("COMMIT;");
	/* Same split-mode dirty-flag logic as svc_db_account_save() */
	 if (services.mode == SVCS_MODE_SPLIT) {
		 if (!reg->dirty)
			services.dirty_count++;
		reg->dirty = true;
	} else {
		reg->dirty = false;
	}
	return true;
}

bool
svc_db_chanreg_delete(const char *channel)
{
	 if (svc_db == NULL || channel == NULL)
		return false;

	static const char sql[] =
	    "DELETE FROM svc_chanregs WHERE channel = ?;";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;
	sqlite3_bind_text(stmt, 1, channel, -1, SQLITE_STATIC);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	return (rc == SQLITE_DONE);
}

/* -------------------------------------------------------------------------
 * Channel access persistence
 * ---------------------------------------------------------------------- */

bool
svc_db_chanaccess_add(const char *channel, struct svc_chanaccess *ca)
{
	 if (svc_db == NULL || channel == NULL || ca == NULL)
		return false;

	static const char sql[] =
	    "INSERT OR REPLACE INTO svc_chanaccess"
	    "  (channel, entity, flags, setter, set_ts)"
	    "  VALUES (?,?,?,?,?);";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;

	sqlite3_bind_text (stmt, 1, channel,    -1, SQLITE_STATIC);
	sqlite3_bind_text (stmt, 2, ca->entity, -1, SQLITE_STATIC);
	sqlite3_bind_int64(stmt, 3, (sqlite3_int64)ca->flags);
	sqlite3_bind_text (stmt, 4, ca->setter, -1, SQLITE_STATIC);
	sqlite3_bind_int64(stmt, 5, (sqlite3_int64)ca->set_ts);

	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	return (rc == SQLITE_DONE);
}

bool
svc_db_chanaccess_delete(const char *channel, const char *entity)
{
	 if (svc_db == NULL || channel == NULL || entity == NULL)
		return false;

	static const char sql[] =
	    "DELETE FROM svc_chanaccess WHERE channel = ? AND entity = ?;";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;
	sqlite3_bind_text(stmt, 1, channel, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, entity,  -1, SQLITE_STATIC);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	return (rc == SQLITE_DONE);
}

/* -------------------------------------------------------------------------
 * Memo persistence
 * ---------------------------------------------------------------------- */

bool
svc_db_memo_insert(struct svc_memo *memo)
{
	 if (svc_db == NULL || memo == NULL)
		return false;

	static const char sql[] =
	    "INSERT INTO svc_memos"
	    "  (to_account, from_account, sent_ts, read, text)"
	    "  VALUES (?,?,?,?,?);";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;

	sqlite3_bind_text (stmt, 1, memo->to_account,   -1, SQLITE_STATIC);
	sqlite3_bind_text (stmt, 2, memo->from_account, -1, SQLITE_STATIC);
	sqlite3_bind_int64(stmt, 3, (sqlite3_int64)memo->sent_ts);
	sqlite3_bind_int  (stmt, 4, memo->read ? 1 : 0);
	sqlite3_bind_text (stmt, 5, memo->text,         -1, SQLITE_STATIC);

	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	 if (rc != SQLITE_DONE)
		return false;

	memo->id = (int)sqlite3_last_insert_rowid(svc_db);
	return true;
}

bool
svc_db_memo_mark_read(int id)
{
	 if (svc_db == NULL)
		return false;

	static const char sql[] =
	    "UPDATE svc_memos SET read = 1 WHERE id = ?;";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;
	sqlite3_bind_int(stmt, 1, id);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	return (rc == SQLITE_DONE);
}

bool
svc_db_memo_delete(int id)
{
	 if (svc_db == NULL)
		return false;

	static const char sql[] = "DELETE FROM svc_memos WHERE id = ?;";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;
	sqlite3_bind_int(stmt, 1, id);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	return (rc == SQLITE_DONE);
}

bool
svc_db_memo_load_for(const char *account, op_dlink_list *out)
{
	 if (svc_db == NULL || account == NULL || out == NULL)
		return false;

	static const char sql[] =
	    "SELECT id, to_account, from_account, sent_ts, read, text"
	    "  FROM svc_memos"
	    " WHERE to_account = ?"
	    " ORDER BY id ASC;";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;
	sqlite3_bind_text(stmt, 1, account, -1, SQLITE_STATIC);

	 while (sqlite3_step(stmt) == SQLITE_ROW)
	{
		const char *col_to   = (const char *)sqlite3_column_text(stmt, 1);
		const char *col_from = (const char *)sqlite3_column_text(stmt, 2);
		const char *col_text = (const char *)sqlite3_column_text(stmt, 5);
		if (col_to == NULL || col_from == NULL || col_text == NULL)
			continue;

		struct svc_memo *m = op_malloc(sizeof *m);

		m->id   = sqlite3_column_int(stmt, 0);
		op_strlcpy(m->to_account,   col_to,   sizeof m->to_account);
		op_strlcpy(m->from_account, col_from, sizeof m->from_account);
		m->sent_ts = (time_t)sqlite3_column_int64(stmt, 3);
		m->read    = (sqlite3_column_int(stmt, 4) != 0);
		op_strlcpy(m->text, col_text, sizeof m->text);

		op_dlinkAddTail(m, &m->node, out);
	}
	sqlite3_finalize(stmt);
	return true;
}

/* -------------------------------------------------------------------------
 * HostServ vhost offers
 * ---------------------------------------------------------------------- */

bool
svc_db_vhost_offer_add(const char *vhost, const char *offered_by)
{
	 if (svc_db == NULL || vhost == NULL || offered_by == NULL)
		return false;

	static const char sql[] =
	    "INSERT OR REPLACE INTO svc_vhost_offers"
	    "  (vhost, offered_by, offered_ts) VALUES (?,?,?);";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;
	sqlite3_bind_text (stmt, 1, vhost,      -1, SQLITE_STATIC);
	sqlite3_bind_text (stmt, 2, offered_by, -1, SQLITE_STATIC);
	sqlite3_bind_int64(stmt, 3, (sqlite3_int64)op_current_time());
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	return (rc == SQLITE_DONE);
}

bool
svc_db_vhost_offer_delete(const char *vhost)
{
	 if (svc_db == NULL || vhost == NULL)
		return false;

	static const char sql[] =
	    "DELETE FROM svc_vhost_offers WHERE vhost = ?;";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;
	sqlite3_bind_text(stmt, 1, vhost, -1, SQLITE_STATIC);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	return (rc == SQLITE_DONE);
}

bool
svc_db_vhost_offers_load(op_dlink_list *out)
{
	 if (svc_db == NULL || out == NULL)
		return false;

	static const char sql[] =
	    "SELECT vhost, offered_by, offered_ts FROM svc_vhost_offers;";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;

	 while (sqlite3_step(stmt) == SQLITE_ROW)
	{
		const char *col_vhost      = (const char *)sqlite3_column_text(stmt, 0);
		const char *col_offered_by = (const char *)sqlite3_column_text(stmt, 1);
		if (col_vhost == NULL || col_offered_by == NULL)
			continue;

		struct svc_vhost_offer *vo = op_malloc(sizeof *vo);
		op_strlcpy(vo->vhost,      col_vhost,      sizeof vo->vhost);
		op_strlcpy(vo->offered_by, col_offered_by, sizeof vo->offered_by);
		vo->offered_ts = (time_t)sqlite3_column_int64(stmt, 2);
		op_dlinkAddTail(vo, &vo->node, out);
	}
	sqlite3_finalize(stmt);
	return true;
}

/* -------------------------------------------------------------------------
 * Account property persistence
 * ---------------------------------------------------------------------- */

/*
 * svc_db_account_prop_save - upsert a persistent property row.
 *
 * Writes or overwrites the (account_name, prop_name) row in
 * svc_account_props.  Called when:
 *   • The user runs:  PROP account:me PERSIST key          (mark + save)
 *   • A persistent prop's value changes via a local SET    (value update)
 */
bool
svc_db_account_prop_save(const char *account_name, const struct Property *prop)
{
	 if (svc_db == NULL || account_name == NULL || prop == NULL)
		return false;

	static const char sql[] =
	    "INSERT OR REPLACE INTO svc_account_props"
	    "  (account_name, prop_name, prop_value, set_at, setter)"
	    "  VALUES (?,?,?,?,?);";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
	{
		ilog(L_MAIN, "services_db: account_prop_save prepare: %s",
		     sqlite3_errmsg(svc_db));
		return false;
	}
	sqlite3_bind_text (stmt, 1, account_name, -1, SQLITE_STATIC);
	sqlite3_bind_text (stmt, 2, prop->name,   -1, SQLITE_STATIC);
	sqlite3_bind_text (stmt, 3, prop->value,  -1, SQLITE_STATIC);
	sqlite3_bind_int64(stmt, 4, (sqlite3_int64)prop->set_at);
	sqlite3_bind_text (stmt, 5, prop->setter ? prop->setter : "",
	                   -1, SQLITE_STATIC);

	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	 if (rc != SQLITE_DONE)
	{
		ilog(L_MAIN, "services_db: account_prop_save step: %s",
		     sqlite3_errmsg(svc_db));
		return false;
	}
	return true;
}

/*
 * svc_db_account_prop_delete - remove a persistent property row.
 *
 * Idempotent: safe to call even if the property was never persisted.
 * Called when:
 *   • The user runs:  PROP account:me PERSIST key off      (unmark)
 *   • A persistent prop is deleted:  PROP account:me key : (value empty)
 */
bool
svc_db_account_prop_delete(const char *account_name, const char *prop_name)
{
	 if (svc_db == NULL || account_name == NULL || prop_name == NULL)
		return false;

	static const char sql[] =
	    "DELETE FROM svc_account_props"
	    " WHERE account_name = ? AND prop_name = ?;";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;
	sqlite3_bind_text(stmt, 1, account_name, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, prop_name,    -1, SQLITE_STATIC);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	return (rc == SQLITE_DONE);
}

/*
 * svc_db_account_props_load_into - restore persistent properties for one
 * account from the DB into an in-memory prop_list.
 *
 * Called from h_ircx_account_login (in m_ircx_prop_entity_account.c) when
 * a user successfully identifies.  Properties already present in prop_list
 * (loaded via startup or TPROP burst from another server) are left intact
 * so the network-synchronised version takes precedence over the disk copy.
 *
 * Returns true on success (even if no rows were found).
 */
bool
svc_db_account_props_load_into(const char *account_name, op_dlink_list *prop_list)
{
	 if (svc_db == NULL || account_name == NULL || prop_list == NULL)
		return false;

	static const char sql[] =
	    "SELECT prop_name, prop_value, set_at, setter"
	    "  FROM svc_account_props"
	    " WHERE account_name = ?;";
	sqlite3_stmt *stmt;
	 if (sqlite3_prepare_v2(svc_db, sql, -1, &stmt, NULL) != SQLITE_OK)
	{
		ilog(L_MAIN, "services_db: account_props_load_into prepare: %s",
		     sqlite3_errmsg(svc_db));
		return false;
	}
	sqlite3_bind_text(stmt, 1, account_name, -1, SQLITE_STATIC);

	 while (sqlite3_step(stmt) == SQLITE_ROW)
	{
		const char *pn  = (const char *)sqlite3_column_text(stmt, 0);
		const char *pv  = (const char *)sqlite3_column_text(stmt, 1);
		time_t set_at   = (time_t)sqlite3_column_int64(stmt, 2);
		const char *stt = (const char *)sqlite3_column_text(stmt, 3);

		 if (pn == NULL)
			continue;

		/* Network-synchronised copy takes precedence */
		 if (propertyset_find(prop_list, pn) != NULL)
			continue;

		struct Property *prop =
		    propertyset_add_raw(prop_list, pn, pv, stt, set_at);
		 if (prop != NULL)
			prop->persistent = true;
	}
	sqlite3_finalize(stmt);
	return true;
}

/* -------------------------------------------------------------------------
 * Dirty-record flush (called after netsplit resolution)
 * ---------------------------------------------------------------------- */

/*
 * Callback for op_radixtree_foreach: save any account marked dirty.
 */
struct flush_cb_state {
	int count;
};

static int
flush_account_cb(const char *key, void *data, void *privdata)
{
	(void)key;
	struct svc_account *acct = data;
	struct flush_cb_state *st = privdata;

	 if (acct->dirty)
	{
		 if (svc_db_account_save(acct))
		{
			acct->dirty = false;
			st->count++;
		}
	}
	return 0;
}

static int
flush_chanreg_cb(const char *key, void *data, void *privdata)
{
	(void)key;
	struct svc_chanreg *reg = data;
	struct flush_cb_state *st = privdata;

	 if (reg->dirty)
	{
		 if (svc_db_chanreg_save(reg))
		{
			reg->dirty = false;
			st->count++;
		}
	}
	return 0;
}

int
svc_db_flush_dirty(void)
{
	 if (svc_db == NULL)
		return 0;

	struct flush_cb_state st = { .count = 0 };

	/*
	 * Do NOT wrap with an outer BEGIN/COMMIT here.  svc_db_account_save()
	 * and svc_db_chanreg_save() each manage their own transaction
	 * internally.  SQLite does not support nested transactions via BEGIN;
	 * the outer BEGIN would succeed, then each inner BEGIN would silently
	 * fail, causing the inner COMMIT to commit the outer transaction
	 * prematurely and leaving subsequent saves without a transaction.
	 *
	 * Each save is individually atomic.  For throughput-sensitive paths
	 * (e.g. large post-split dirty flushes) callers should prefer the
	 * S2S SVCSREG/SVCSCHAN burst path which batches records via TCP
	 * send-queue coalescing rather than individual SQLite transactions.
	 */
	op_radixtree_foreach(svc_account_dict, flush_account_cb, &st);
	op_radixtree_foreach(svc_chanreg_dict, flush_chanreg_cb, &st);

	 if (st.count > 0)
		ilog(L_MAIN, "services_db: flushed %d dirty records", st.count);

	return st.count;
}
