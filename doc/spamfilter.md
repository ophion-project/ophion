# Ophion Spam Filter Reference

The `m_spamfilter` module provides content-based message filtering that is
more flexible and accurate than traditional IRC spam filters.  Rules are
evaluated by accumulating a score across all matching patterns; a message
is only acted upon when the combined score reaches a configurable threshold.
This dramatically reduces false positives.

## Key Features

- **Scoring** — every rule contributes a score.  A message is only acted on
  when the sum of all matching rules reaches the threshold.  Partial matches
  from multiple rules compound; a single marginally suspicious keyword never
  triggers a false positive on its own.

- **Regex support** — rules can use full POSIX extended regular expressions
  (case-insensitive by default) in addition to simple glob wildcards.

- **Graduated actions** — four response levels in increasing severity:
  `warn → block → kill → kline`.

- **Scoped targets** — filter channel messages, private messages, and/or
  notices independently.

- **Exemptions** — IRC operators and/or services-authenticated users can be
  globally excluded from filtering.

- **REHASH-safe** — config-file rules are torn down and rebuilt on every
  `REHASH` so the running state always reflects ircd.conf.

- **Runtime management** — operators can add, delete, and list rules live
  via the `SPAMFILTER` IRC command without editing ircd.conf or restarting.

---

## Configuration (ircd.conf)

Rules are defined with `spamfilter {}` blocks.  Multiple blocks may appear;
rules are evaluated in file order.

### Settings-only block

A block without a `match` directive adjusts global settings but does not
create a rule.

```
spamfilter {
    threshold         = 100;   /* score needed to fire (default: 100)        */
    exempt_opers      = yes;   /* operators bypass the filter (default: yes) */
    exempt_registered = no;    /* services-authed users bypass (default: no) */
};
```

The last `threshold`/`exempt_*` values seen across all blocks win.

### Rule block

```
spamfilter {
    match  = "pattern";         /* required — glob wildcard or regex          */
    type   = glob;              /* glob | regex                (default: glob) */
    target = all;               /* channel|private|notice|all  (default: all)  */
    action = block;             /* warn|block|kill|kline       (default: block) */
    reason = "Human reason.";   /* shown to opers/sender/in logs (optional)     */
    score  = 100;               /* points contributed on match (default: 100)   */
};
```

### Directives

| Directive | Values | Default | Description |
|-----------|--------|---------|-------------|
| `match` | string | — | Pattern to test (required to create a rule). |
| `type` | `glob` / `regex` | `glob` | Glob uses `*` and `?` wildcards; regex uses POSIX ERE, always case-insensitive. |
| `target` | `channel` / `private` / `notice` / `all` | `all` | Which message types to filter. |
| `action` | `warn` / `block` / `kill` / `kline` | `block` | What to do when triggered (see below). |
| `reason` | quoted string | — | Shown to opers and used as kill/kline reason. |
| `score` | 1–10000 | 100 | Points this rule adds to the per-message total. |
| `threshold` | ≥ 1 | 100 | Total score required to fire (global, last value wins). |
| `exempt_opers` | `yes` / `no` | `yes` | Skip the filter for IRC operators. |
| `exempt_registered` | `yes` / `no` | `no` | Skip the filter for services-authed users. |

### Actions

| Action | Effect |
|--------|--------|
| `warn` | Let the message through; send a server notice to opers (SNO_GENERAL). |
| `block` | Drop the message; sender receives `ERR_CANNOTSENDTOCHAN` (404). |
| `kill` | Disconnect the sender with the filter reason as the quit message. |
| `kline` | Add a 1-hour temporary K-line for the sender's user@host and disconnect them. |

When multiple matching rules carry different actions, the **most severe**
action is applied (`kline > kill > block > warn`).

### Pattern tips

**Glob** patterns:
- `*` matches any sequence of characters (including empty).
- `?` matches exactly one character.
- Example: `*buy cheap*` matches any message containing "buy cheap".

**Regex** patterns:
- Full POSIX ERE syntax, always applied case-insensitively.
- A leading `(?i)` prefix is silently stripped (redundant; `REG_ICASE` is
  always applied).
- Example: `(free money|click here|limited offer)` matches any of the three phrases.

### Example configuration

```
/* Global settings */
spamfilter {
    threshold         = 100;
    exempt_opers      = yes;
    exempt_registered = no;
};

/* High-confidence URL spam — fires on its own */
spamfilter {
    match  = "*bit.ly*";
    type   = glob;
    target = all;
    action = block;
    reason = "URL shortener spam is not permitted.";
    score  = 100;
};

/* Partial match — needs companion rule(s) to cross the threshold */
spamfilter {
    match  = "(free|click|limited offer)";
    type   = regex;
    target = channel;
    action = warn;
    reason = "Possible advertising content";
    score  = 60;
};

/* Escalation: combined score >= 100 → block */
spamfilter {
    match  = "*http*";
    type   = glob;
    target = channel;
    action = block;
    reason = "Suspected URL spam";
    score  = 50;
};

/* Automatic ban for known aggressive spam text */
spamfilter {
    match  = "*FREE MONEY CLICK NOW*";
    type   = glob;
    target = all;
    action = kline;
    reason = "Automated spam ban";
    score  = 100;
};
```

---

## Runtime Management (SPAMFILTER command)

IRC operators can manage rules at runtime without editing ircd.conf or
running REHASH.  Runtime rules take effect immediately and persist until
the server restarts or until explicitly deleted.

**Runtime rules are NOT reset by REHASH.**  Config-file rules are rebuilt
on REHASH; runtime rules survive.

### `SPAMFILTER LIST`

List all active rules (both config-file and runtime).

```
/SPAMFILTER LIST
```

Output (one NOTICE per rule):
```
-stress.test- SPAMFILTER 1: [static] type=glob target=all action=block score=100 match=*buy cheap* reason=URL spam
-stress.test- SPAMFILTER 2: [runtime] type=regex target=channel action=warn score=100 match=(promo|deal) reason=Advertising
-stress.test- SPAMFILTER LIST: 2 rule(s) active (threshold=100, exempt_opers=yes, exempt_registered=no)
```

### `SPAMFILTER ADD`

Add a new runtime rule immediately.

```
/SPAMFILTER ADD <type> <target> <action> <match> [:<reason>]
```

| Parameter | Values |
|-----------|--------|
| `type` | `glob` or `regex` |
| `target` | `channel`, `private`, `notice`, or `all` |
| `action` | `warn`, `block`, `kill`, or `kline` |
| `match` | Pattern string (quote with `:` prefix if it contains spaces) |
| `reason` | Optional; prefix with `:` to allow spaces |

The score defaults to 100 for runtime rules.

**Examples:**
```
/SPAMFILTER ADD glob all block *buy-now* :No advertising
/SPAMFILTER ADD regex channel warn "(casino|poker|slots)" :Gambling keywords
/SPAMFILTER ADD glob private kill *@phishing.example* :Phishing link
```

### `SPAMFILTER DEL`

Remove runtime rules whose pattern exactly matches the given string.
Config-file (static) rules cannot be deleted at runtime.

```
/SPAMFILTER DEL <match>
```

Example:
```
/SPAMFILTER DEL *buy-now*
```

### `SPAMFILTER CLEAR`

Remove **all** runtime rules.  Config-file rules are unaffected.

```
/SPAMFILTER CLEAR
```

---

## Oper Privileges

All `SPAMFILTER` subcommands require IRC operator status (`UMODE +o`).
No specific privilege flag beyond basic oper is required.

---

## Logging

All filter hits are logged to the server's general notice mask (`SNO_GENERAL`).
`kill` and `kline` events are also written to the K-line log (`L_KLINE`).
`SPAMFILTER ADD`, `DEL`, and `CLEAR` operator actions are logged to the
main server log (`L_MAIN`).

---

## Interaction with REHASH

On every `REHASH`:
1. All config-file (static) rules are cleared.
2. Global settings are reset to defaults.
3. The new config is read; any `spamfilter {}` blocks create fresh static rules.
4. Runtime rules (added via `SPAMFILTER ADD`) are **untouched**.

This means runtime rules accumulate across REHASHes.  Use `SPAMFILTER CLEAR`
or `SPAMFILTER DEL` to remove them, or restart the server.

---

## Module Loading

The module (`m_spamfilter.so`) is installed into the `autoload/` directory
and loads automatically at startup.

If you place `spamfilter {}` blocks in ircd.conf, ensure the module loads
**before** those blocks are parsed.  The easiest way is to add an explicit
`modules {}` block before the `spamfilter {}` blocks:

```
/* Load m_spamfilter before spamfilter{} blocks */
modules {
    module = "m_spamfilter";
};

spamfilter {
    threshold = 100;
    ...
};
```

Without this, the config parser will emit "Configuration block 'spamfilter'
is not defined" errors on cold start (because autoload runs after the initial
config parse).  On subsequent REHASHes the module is already loaded, so the
error only affects the first startup.

---

## Test Suite

A comprehensive stress test is provided at `tests/test_spamfilter.py`.
It requires a running ircd listening on `127.0.0.1:16667`.

```
python3 tests/test_spamfilter.py
```

The suite covers 23 sections:
- Static glob/regex rules across all target types
- Scoring (partial + combined rules)
- All four actions (warn/block/kill/kline)
- Oper exemption
- Concurrent flood (20 clients)
- False-positive battery (50 clean messages)
- Unicode and edge-case input
- Runtime SPAMFILTER commands (ADD, DEL, CLEAR, LIST)
