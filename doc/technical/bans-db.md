# Ban Persistence: in-process SQLite (`bans_db`)

Copyright (c) 2026 Ophion development team.

---

## Overview

Ophion stores K-lines, D-lines, X-lines, RESVs, and GAGs in a local SQLite3
database (`etc/ban.db`) so they survive server restarts and are reloaded
automatically.  The implementation lives in `ircd/bans_db.c` and
`include/bans_db.h`.

This document explains **why** the old architecture was replaced, **what**
changed, and **how** the new layer works.

---

## Why the old `bandb` subprocess was replaced

The original Charybdis ban-persistence design (imported from ircd-ratbox in
charybdis 3.2.0) used a separate helper process — `bandb` — that the ircd
communicated with over a Unix socket pair.  The protocol used single-character
operation codes:

| Code | Meaning |
|------|---------|
| `A` | Add ban |
| `D` | Delete ban |
| `L` | Load all bans |
| `C` | Clear all bans |

This worked, but had several practical pain points:

1. **Crash / restart mismatch.** If the ircd crashed while writes were queued
   for `bandb`, the in-memory state and the on-disk state could diverge.  A
   pending-write list existed to handle this, but it was complex to keep
   correct across all code paths.

2. **Fork/exec overhead.** Every ircd startup required spawning `bandb`,
   waiting for the socket pair, and exchanging a handshake before any bans
   could be loaded.

3. **Race conditions during netbursts.** On a busy server, KLINE commands
   issued during a server-link burst could arrive at `bandb` out of order
   relative to the UNKLINE operations that followed them.

4. **Redundancy with `services_db`.** By the time this change was made,
   Ophion already opened a direct SQLite3 connection for the services
   database (`ircd/services_db.c`).  Running a separate process for bans
   when the same SQLite API was already in use in-process was unnecessary
   complexity.

5. **Two separate SQLite amalgamations.** `bandb` linked against its own
   copy of `sqlite3.c`; the ircd linked against another.  Both needed to be
   kept in sync.

The solution was straightforward: open `ban.db` directly inside the ircd
process, using exactly the same API already used for `services.db`.

---

## What changed

### Removed

- `bandb/` — the helper-process binary and all its C sources (everything
  except the SQLite amalgamation itself and `meson.build`).
- `bandb/bantool` — the import/export utility for the old flat-file bans.
- `bandb/rsdb.*` — the helper library that wrapped SQLite for `bandb`.
- `bandb/bandbi.c` — the IPC framing layer (letter-coded protocol).
- `ircd/bandbi.c` — the ircd side of the IPC socket pair.
- `include/bandbi.h` — the IPC data structures and constants.
- The `[IRCD_PATH_BANDB_SOCKET]` path entry and everything that depended on it.

### Added

- `ircd/bans_db.c` — in-process SQLite ban storage (≈ 420 lines).
- `include/bans_db.h` — public API for the five ban types.

### Kept

- `bandb/sqlite3.c`, `bandb/sqlite3.h` — the SQLite amalgamation, now the
  canonical copy shared by both `services_db.c` and `bans_db.c`.  Compiled
  into `libircd.so` via `ircd/meson.build`.
- `bandb/meson.build` — a stub with a comment explaining the current state.

---

## Database schema

All five tables (`kline`, `dline`, `xline`, `resv`, `gag`) use the same
column layout:

```sql
CREATE TABLE IF NOT EXISTS kline (
  mask1      TEXT    NOT NULL,
  mask2      TEXT    NOT NULL DEFAULT '',
  oper       TEXT    NOT NULL DEFAULT '',
  reason     TEXT    NOT NULL DEFAULT '',
  set_at     INTEGER NOT NULL DEFAULT 0,
  perm       INTEGER NOT NULL DEFAULT 0,
  expire_at  INTEGER NOT NULL DEFAULT 0,
  UNIQUE (mask1, mask2)
);
```

| Column | Purpose |
|--------|---------|
| `mask1` | Primary identifier: user (KLINE), IP/CIDR (DLINE), gecos regex (XLINE), nick or channel (RESV), user@host (GAG) |
| `mask2` | Secondary identifier: host (KLINE only); empty string for all other types |
| `oper` | Oper account that placed the ban (operhash string) |
| `reason` | Ban reason shown to users |
| `set_at` | Unix timestamp of when the ban was created |
| `perm` | 1 = permanent (never auto-expires); 0 = temporary |
| `expire_at` | Absolute unix expiry timestamp; 0 = no automatic expiry |

The `UNIQUE (mask1, mask2)` constraint means that `INSERT OR REPLACE` is
idempotent: setting the same ban twice updates the existing row rather than
creating a duplicate.  This matches what `already_placed_kline()` (and its
equivalents for other types) does in the IRC command handlers.

---

## API

```c
/* Lifecycle */
bool bans_db_init(void);
void bans_db_shutdown(void);

/* Write */
void bans_db_add(ban_type type, const char *mask1, const char *mask2,
                 const char *oper, const char *reason,
                 bool perm, time_t expire_at);
void bans_db_del(ban_type type, const char *mask1, const char *mask2);

/* Read / apply */
void bans_db_apply_all(void);
void bans_db_load_gags(bans_db_gag_fn cb);
```

`bans_db_add()` and `bans_db_del()` use pre-compiled prepared statements
(one per operation per ban type = 15 statements total).  They are reset and
re-executed rather than reparsed on each call.

---

## Lifecycle

```
ircd startup
  └─ bans_db_init()
       ├─ sqlite3_open_v2(ban.db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)
       ├─ PRAGMA journal_mode = WAL
       ├─ CREATE TABLE IF NOT EXISTS … (five tables)
       └─ sqlite3_prepare_v2() × 15  (insert, delete, select per type)

  └─ rehash_bans()        ← called immediately after bans_db_init()
       └─ bans_db_apply_all()
            ├─ clear_out_address_conf_bans()   (remove old kline/dline from memory)
            ├─ clear_s_newconf_bans()           (remove old xline/resv from memory)
            ├─ SELECT * FROM kline / dline / xline / resv
            │    └─ apply_ban_row() per row
            │         ├─ validate_kline() / validate_dline() / …
            │         └─ add_conf_by_address() or add_to_resv_hash()
            └─ check_banned_lines()             (disconnect newly-matched clients)

oper sets KLINE
  └─ bans_db_add(BAN_KLINE, user, host, oper, reason, true, 0)
       └─ sqlite3_reset(stmt_insert[BAN_KLINE])
          sqlite3_bind_text(…)
          sqlite3_step(…)          ← synchronous; returns before sendto_one_notice

oper issues UNKLINE
  └─ bans_db_del(BAN_KLINE, user, host)
       └─ sqlite3_reset(stmt_delete[BAN_KLINE])
          sqlite3_bind_text(…)
          sqlite3_step(…)

ircd shutdown / SIGTERM
  └─ bans_db_shutdown()
       └─ sqlite3_finalize() × 15
          sqlite3_close(bans_db)
```

---

## WAL mode and concurrency

The database is opened in WAL (write-ahead logging) mode:

```c
sqlite3_exec(bans_db, "PRAGMA journal_mode = WAL;", …);
```

WAL allows readers to proceed without blocking while a write is in progress.
Because the ircd is single-threaded for IRC command processing, true
concurrent writes are not possible, but WAL still improves crash safety:
a completed `INSERT OR REPLACE` is durable even if the process is killed
immediately afterward.

The stress tests (`tests/test_bans_db.py`, §§21–25) exercise the database
at scale — 300 simultaneous writes across 10 oper connections, 500-entry
REHASH loops, and concurrent KLINE + REHASH threads — and all 42 sections
pass cleanly.

---

## ircd.conf: `use_propagated_bans`

The `general{}` option `use_propagated_bans` controls whether KLINE, XLINE,
and RESV are treated as network-wide propagated bans (the `BAN` server
command) or as local-only bans.

When `use_propagated_bans = yes` (the default), permanent bans with
`tkline_time == 0` are rejected with "Cannot set a permanent global ban" if
the server has no linked peers.  This is by design: a global permanent ban
with no peers to propagate to is probably a configuration mistake.

**Single-server deployments** should set `use_propagated_bans = no;` in
`general{}`.  Bans are then always local-scope and are written to `ban.db`
regardless of propagation state.

**Multi-server networks** should leave it at `yes` and rely on the `BAN`
burst to distribute bans to newly linked servers.

---

## ircd.conf: `oper:ban`

The RESV command (and all other local ban commands — KLINE, DLINE, XLINE and
their UN\* variants) requires the `oper:ban` privilege (`IsOperBan()`).  This
privilege must be included in any `privset{}` that should be allowed to set
or remove bans and RESVs.  It is present in the `global_op` and `admin`
privsets in `doc/reference.conf`.

---

## STATS K format and UNKLINE

`STATS K` (numeric 216) reports bans in the format:

```
K <host> * <user> :<reason>
```

Note that host and user appear as **separate fields**, not as `user@host`.
The oper-info suffix (oper account and address) is appended after the reason.
When parsing `STATS K` output to find or remove a specific ban, use the
`" K <host> * <user> :"` pattern rather than matching `user@host` as a
substring.

`UNKLINE` expects `user@host` in its first parameter:

```
UNKLINE user@host
```

The user part is subject to `USERLEN` (10-character) truncation by the KLINE
command.  UNKLINE does **not** truncate: it passes the raw argument to the
lookup function.  If the user part of the mask submitted to KLINE was longer
than `USERLEN`, the stored (truncated) user will not match the full string
passed to UNKLINE.  Always use user parts of 10 characters or fewer.

Permanent X-lines appear under `STATS X` (uppercase), not `STATS x`; the
lowercase variant shows only temporary X-lines.  The same applies to RESVs:
`STATS Q` for permanent, `STATS q` for temporary.

---

## The `bandb/` directory FAQ

**Q: Why does `bandb/` still exist if the subprocess is gone?**

A: The directory holds the canonical `sqlite3.c` / `sqlite3.h` amalgamation
(version 3.x).  Both `ircd/bans_db.c` and `ircd/services_db.c` `#include
<sqlite3.h>`, and `ircd/meson.build` compiles `sqlite3.c` as a private source
file in the `ircd` library.  The `bandb/` directory is simply the agreed-upon
location for this amalgamation in the source tree.

**Q: Is anything in `bandb/` compiled separately?**

A: No.  `bandb/meson.build` contains only a comment; no `library()`,
`executable()`, or `files()` declarations remain.  Nothing from `bandb/` is
built as an independent target.

**Q: Where are the old `bandb` and `bantool` binaries?**

A: Removed.  If you need to inspect or migrate a `ban.db` file created by
the old helper, use the `sqlite3` command-line tool directly.  The schema
is unchanged — only the writer changed.
