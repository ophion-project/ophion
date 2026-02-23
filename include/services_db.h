/*
 * include/services_db.h — Services SQLite persistence layer
 *
 * Uses a dedicated SQLite database (services.db) separate from bandb.
 * All tables are prefixed with svc_.  The DB is opened directly via the
 * SQLite3 amalgamation already present in bandb/sqlite3.c.
 *
 * On startup, svc_db_init() creates the schema if missing, then loads
 * all records into the in-memory radixtrees (svc_account_dict, etc.).
 * All write functions update both the in-memory store and the DB.
 *
 * Copyright (c) 2026 Ophion development team.  GPL v2.
 */

#ifndef OPHION_SERVICES_DB_H
#define OPHION_SERVICES_DB_H

#include "services.h"
#include "propertyset.h"

/* Open/create the database.  path may be NULL to use services.db_path. */
bool svc_db_init(const char *path);
void svc_db_shutdown(void);

/* ---- Account persistence ---- */
bool svc_db_account_load_all(void);
bool svc_db_account_save(struct svc_account *acct);
bool svc_db_account_delete(const char *name);
bool svc_db_account_update_lastseen(struct svc_account *acct);

/* ---- Nick persistence ---- */
bool svc_db_nick_add(const char *nick, const char *account_name);
bool svc_db_nick_delete(const char *nick);

/* ---- Certificate fingerprint persistence ---- */
bool svc_db_certfp_add(const char *account_name, const char *certfp);
bool svc_db_certfp_delete(const char *account_name, const char *certfp);

/* ---- Channel registration persistence ---- */
bool svc_db_chanreg_load_all(void);
bool svc_db_chanreg_save(struct svc_chanreg *reg);
bool svc_db_chanreg_delete(const char *channel);

/* ---- Channel access persistence ---- */
bool svc_db_chanaccess_add(const char *channel, struct svc_chanaccess *ca);
bool svc_db_chanaccess_delete(const char *channel, const char *entity);

/* ---- Memo persistence ---- */
bool svc_db_memo_insert(struct svc_memo *memo);
bool svc_db_memo_mark_read(int id);
bool svc_db_memo_delete(int id);
bool svc_db_memo_load_for(const char *account, op_dlink_list *out);

/* ---- HostServ vhost offers ---- */
bool svc_db_vhost_offer_add(const char *vhost, const char *offered_by);
bool svc_db_vhost_offer_delete(const char *vhost);
bool svc_db_vhost_offers_load(op_dlink_list *out);

/* ---- Account property persistence ---- */
/*
 * Account properties can be marked "persistent" by the owning user via
 * PROP account:name PERSIST key [on|off].  Persistent properties are saved
 * to the svc_account_props table and reloaded into the in-memory Account
 * radixtree on startup and whenever the account is identified.
 *
 * Persistence is LOCAL: the persistent flag is not carried in TPROP/BTPROP
 * server-to-server messages.  Network synchronisation after a restart
 * restores all properties via burst; the DB copy serves as a fallback for
 * the window between restart and network reconnection.
 */

/*
 * svc_db_account_prop_save - upsert a persistent property for account_name.
 * Stores the property's name, value, set_at timestamp, and setter.
 * Returns true on success.
 */
bool svc_db_account_prop_save(const char *account_name, const struct Property *prop);

/*
 * svc_db_account_prop_delete - remove a persistent property from the DB.
 * Idempotent: safe to call even if the property was not persistent.
 */
bool svc_db_account_prop_delete(const char *account_name, const char *prop_name);

/*
 * svc_db_account_props_load_into - load all persistent properties for
 * account_name from the DB into prop_list.  Properties that are already
 * present in prop_list (loaded via TPROP burst) are left untouched so
 * that the network-synchronised version takes precedence over the on-disk
 * copy.  Newly loaded properties have their persistent flag set to true.
 */
bool svc_db_account_props_load_into(const char *account_name, op_dlink_list *prop_list);

/* ---- Bulk dirty-record sync after netsplit resolution ---- */
int  svc_db_flush_dirty(void);   /* returns count of dirty records written */

#endif /* OPHION_SERVICES_DB_H */
