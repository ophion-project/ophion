# News

Ophion is a fork of charybdis. Copyright (c) 2024-2026 Ophion development team.
See LICENSE for licensing details (GPL-2.0-or-later).

## Ophion

### Ophion-specific additions (since charybdis fork)

#### EVENT system: per-type masks + SNOMASK + snotice hook (2026-03-19)

Each event type now has its own independent subject-glob (`masks[EVENT_MAX_TYPES][256]`
replaces the previous single shared `mask` field).  Setting a mask for SNOMASK no
longer clobbers the mask for CHANNEL, USER, or any other type — every `EVENT ADD <type>
[mask]` call updates only that type's slot.

All server notices sent via `sendto_realops_snomask()` now fire the new
`"snotice"` hook (`hook_data_snotice`: flags, level, snoletter, text) before
delivery to local operators.  The IRCX EVENT module consumes this hook to
expose a new **SNOMASK** event type:

```
EVENT ADD SNOMASK g     — subscribe to +g (general) server notices
EVENT ADD SNOMASK *     — subscribe to all server notices
EVENT DELETE SNOMASK    — unsubscribe
```

The subscription mask is matched against the snomask letter for the notice
(e.g. "g", "c", "r").  This completes the EVENT system's goal of routing
all oper-visible activity through a single subscription API:

| Event type | Replaces / supplements |
|------------|------------------------|
| CHANNEL    | sno_channelcreate (+l) |
| MEMBER     | join/part/kick monitoring |
| USER       | sno_globalnickchange (+n), sno_farconnect, sno_globaloper, sno_globalkline |
| SERVER     | sno_routing (netjoin/netsplit) |
| OPERSPY    | spy_* extension modules, sno_whois |
| OPERWALL   | operwall broadcasts |
| **SNOMASK**| **All remaining sendto_realops_snomask() notices** |

The `"snotice"` hook is also available to Python modules and C extensions:

```python
@ophion.hook("snotice")
def on_snotice(data):
    if data.snoletter == 'g':
        log(f"General snotice: {data.text}")
```

#### S2S hardening round 18 (2026-03-19)

Security improvements to the SVCS\* server-to-server protocol:

- **ms_svcsid**: added missing `services.enabled` guard (all other handlers
  had it; ms_svcsid silently lacked it, allowing suser writes when services
  are disabled).
- **ms_svcsmode HUB**: reject SVCSMODE HUB from a server other than the
  established hub; log and return without relay to prevent a rogue leaf from
  poisoning downstream hub-pointer state.
- **ms_svcsmode SPLIT**: only honour SPLIT from the known hub; a rogue leaf
  cannot drive the network into split mode.
- **ms_svcsburst**: replace `atoi()` with `strtol()` + bounds check; reject
  negative or overflow burst counts with a snomask notice.
- **propagation helpers**: add `if (plen < 0)` guard after every `snprintf()`
  before casting to `size_t` — a negative return cast to `size_t` wraps to
  SIZE_MAX and would cause `strnlen()` to scan unbounded memory.

#### setup.py revamp to v2.1 (2026)

**`setup.py` + `tools/setup.py` — massive UX and feature refresh**:

- **Version constant** — `VERSION = "2.1.0"` exposed in all banners,
  `--help` output, and the new `--version` / `-V` flag
  (`ophion-setup 2.1.0` and exit).

- **Startup banner** — full-width `╔══╗` box-drawing banner with version
  shown on every interactive invocation.

- **`section()` / `subsection()` / `_divider()`** — revamped visual layer:
  `section()` uses `╔═══╗` borders with bold white title; `subsection()`
  uses `┌─ … ─┐` borders; new `_divider()` for thin horizontal rules.
  Color palette expanded with `_magenta()`, `_blue()`, `_white()`.
  Output glyphs updated to `✔ ▲ ✘ ℹ` with matching colours.

- **`menu_main()`** — color-coded category boxes (cyan for core config,
  magenta for extensions, blue for build, dim for maintenance); live
  status line showing server name, TLS state, operator count, and
  per-extension tags (GeoIP DB count, spam rule count, DNSBL/iplist
  counts, Discord enable/disable).

- **`menu_operators()`** — summary table with per-operator auth-method
  tags (password / certfp / password+certfp / certfp-only).  Detailed
  view (option 3) shows user mask, privset, truncated fingerprint, and
  SASL EXTERNAL note for certfp-only operators.

- **`menu_servers()`** — summary table with host:port and auth-method tag
  per connect block.  New **"View server link details"** option (was a
  plain name list) shows host, port, hub_mask, flags, and fingerprint.
  Helper `_server_link_tag()` detects certfp-only vs certfp+password vs
  password-only authentication.

- **`wizard_new()`** — step-progress bar `[██░░░░] Step N/M` printed
  before each wizard section; box-drawing banner with VERSION; green
  `╔ Setup complete! ╗` completion box; binary path shown with bold
  start-server command.

- **`main()`** — `--version` / `-V` flag; `epilog` with usage examples
  in `--help`; `_print_startup_banner()` called on every interactive
  invocation; improved wizard-depth and install-location prompts.

- **Root `setup.py`** — Python 3.8+ version guard with clear error;
  readability check on `tools/setup.py`; comprehensive docstring
  listing all flags; cleaner `compile()` + `exec()` delegation.

#### Halfop (+h) documentation corrections (2026)

Ophion has no halfop channel membership tier.  The channel membership
levels are voice (+v), op (+o), and owner (+q).  Mode `+h` in Ophion is
the IRCX HIDDEN channel visibility flag (loaded by `m_ircx_modes`), not
a halfop prefix.  Four documentation locations incorrectly described the
`CA_HALFOP` services access tier as producing a `+h` channel mode on
join:

**`include/services.h` — `CA_HALFOP` comment said `+h on join`**:
The comment implied a wire-protocol halfop mode that does not exist.
Corrected to: `access tier — collapses to +o on join (+h is IRCX
HIDDEN, not a halfop mode)`.

**`doc/technical/capab.txt` — `HOPS` entry described halfop support**:
The legacy charybdis `HOPS` capability (halfop `+h` / `%prefix`) is not
implemented in Ophion.  The entry now states this explicitly and
explains what `+h` actually means in this server.

**`doc/technical/services.txt` — `CHANACCESS_HOP` said `auto-halfop (+h on join)`**:
Corrected: the HOP services tier collapses to auto-op (`+o`) because
there is no halfop wire mode.

**`doc/features/invite-notify.txt` — said "half-operators receive invite-notify"**:
Corrected: only channel operators (`+o`) and above receive invite-notify
by default.  The Ophion membership model is clarified inline.

#### Event system polish (2026)

**`libop/src/event.c` — `op_event_io_register_all` re-registers events with stale delay**:
When the I/O backend is reinitialized (e.g. after a signalfd re-setup),
`op_event_io_register_all` re-registers every pending event by calling
`op_io_sched_event(ev, ev->next)`.  `ev->next` was set to the original
`when` at creation time and never updated — so after events had already
fired and been rescheduled, the backend would re-register them with the
original creation-time delay rather than the actual remaining time.
The function now computes `ev->when - op_current_time()` to get the true
remaining time before passing it to the backend.

**`libop/src/event.c` — `op_event_frequency` jitter range comment wrong**:
The function comment claimed the jitter range was "[2/3 * |f|, |f|]" but
the actual formula produces "[2/3 * |f|, 4/3 * |f|]".  Corrected to match
the code.

**`modules/m_ircx_event.c` — duplicate file-header comment**:
The module-level block comment appeared twice (lines 1–26 and 28–53), with
the first copy being an older, incomplete version (missing OPERWALL and
sno_routing entries).  The first copy has been removed.

**`doc/technical/event.txt` — four documentation errors**:
- `op_event_add` was described as "fires once and is automatically removed"
  — it is a recurring event (fired every `when` seconds).  It is
  `op_event_addonce` that fires once.
- `op_event_addonce` was described as "Identical to op_event_add()" — it
  is distinct: frequency=0 makes it a one-shot event.
- `op_event_update` was described as unconditionally rescheduling to now+freq;
  it only pulls the deadline forward if the new time is earlier.
- `op_event_run` lacked the critical note that it is a no-op when the I/O
  backend supports native timer delivery.
- `op_event_next` was described as returning "number of seconds until" the
  next event; it returns an absolute Unix timestamp (or -1 for no events).
- Notes section claimed the `name` parameter "is referenced, not copied"
  when it is in fact duplicated via `op_strndup`.

**`help/opers/event` — wrong default mask**:
The help text described the default subscription mask as "*!*@*$*"; the
actual default set by `get_or_create_event_sub()` is "*".

#### PROP and ACCESS polish (2026)

**`modules/m_ircx_prop.c` — `ms_btprop` aborts burst on first unknown target**:
The `\x1F`-delimited entry loop in `ms_btprop` used `return` in two places that
should have been `continue`: `if (prop_match.prop_list == NULL) return;` and
`if (creation_ts > prop_match.creation_ts) return;`.  A single unresolvable
target name or a stale timestamp entry was silently discarding every remaining
property in the same BTPROP message.  Both are now `continue` so the loop
processes all entries regardless of individual failures.

**`modules/m_ircx_prop_onjoin.c` — ONJOIN message targets the channel instead of the joiner**:
`h_prop_channel_join` sent the ONJOIN welcome message as
`PRIVMSG #channel` (source = channel, target = channel), which is not valid
IRC — a channel cannot be a message source.  The ONPART handler in
`m_ircx_prop_onpart.c` correctly targets `client_p->name` with NOTICE.
ONJOIN now uses the same form: `NOTICE <joiner>` from the channel, consistent
with how ONPART already behaves.

**`modules/m_ircx_prop_entity_account.c` — `h_prop_match` backdates new account to zero**:
When `account_find()` created a brand-new account record (`new == true`) and
the incoming `prop_match->creation_ts` was zero, the `if (new && creation_ts)`
branch was skipped and the `else if (creation_ts < target->creation_ts)` branch
fired instead — setting the new account's creation timestamp to zero and
clearing its (empty) prop list.  The `else if` now guards on
`prop_match->creation_ts != 0`, preventing a zero timestamp from a malformed
burst message from clobbering a freshly-created account record.

**`modules/m_ircx_prop_user_profile.c` — `op_strcasestr` used for glob-pattern key filtering**:
`h_prop_list_append` checked which virtual user properties to emit by calling
`op_strcasestr(data->keys, "NICK")` (and similarly for COUNTRY/REGION/CITY/
ASN/ASORG).  `op_strcasestr` is a substring search, not a glob match, so a
filter of `NI*` would not match `NICK` and the property would be silently
omitted.  All comparisons now use `match(data->keys, key)` (glob), consistent
with the `key_matches()` helper already used in `m_ircx_prop_channel_builtins.c`.
The missing `#include "match.h"` is also added.

**`modules/m_ircx_access_server.c` — duplicate file-header comment**:
The module-level block comment describing the `ACCESS *` sub-commands appeared
twice in the file (identical text, lines 1–40 and 42–79).  The second copy
has been removed.

#### CPython bridge heavy polish (2026)

**`ircd/pymod.c` — `_ircd_sendto_channel_cap` capability-filter bug**:
`_ircd_sendto_channel_cap()` is documented as sending only to local channel
members that have negotiated the named IRCv3 capability.  When the capability
name was unknown to the server (`capability_get()` returning 0), the guard
`if (cap_bit && !IsCapable(mc, cap_bit))` evaluated to `if (0 && ...)` which is
always false — causing the message to be delivered to **every** local member
regardless of capability.  The function now returns immediately with no sends
when `cap_bit == 0`, matching the stated contract.

**`ircd/pymod.c` — dead variable in `_ircd_channel_remove_op`**:
A `char params[...]` variable was initialised to an empty string and then
immediately silenced with `(void)params;` — leftover from an earlier revision.
The variable served no purpose and has been removed.

**`ircd/pymod.c` — struct comment fix**:
The `registered_hooks` field of `struct pymod_state` was documented as "list of
int slot indices" when in fact it stores `(slot_index, callable)` tuples (needed
so that `pymod_unload()` can remove a specific module's callable without
disturbing other modules sharing the same hook slot).

**`python/ophion/__init__.py` — `server_time_now()` fallback bug**:
The `_ircd is None` fallback (used in unit-test contexts) called
`datetime.datetime.now()` **twice**: once to format the date/time string and a
second time (without `timezone.utc`) to obtain the milliseconds.  The two calls
could return different timestamps, and the second used local time rather than
UTC.  Both calls are now replaced by a single `datetime.now(timezone.utc)`.

**`python/ophion/__init__.py` — `Client.__eq__` / `Channel.__eq__`**:
Each call to a C bridge function that returns a client or channel wraps the
pointer in a **new** `PyCapsule` object.  Two `Client` proxies for the same
underlying `struct Client*` therefore had different capsule identities, causing
`client_a == client_b` to be `False` even though both represented the same
connected user.  Equality and hashing are now based on the UID (for `Client`)
and channel name (for `Channel`), so proxy objects compare correctly when
collected in sets or used as dict keys.

**`doc/technical/pymod.txt` — documentation corrections and additions**:
- `pymod_unload` description: clarified that hook *trampolines* stay registered
  in the C hook chain; only the Python callables for the unloading module are
  removed.
- `ophion._ircd` method table: added missing `sendto_channel_cap`,
  `all_channels`, `client_away`, `client_has_cap`, `client_cap_list`,
  `make_msgid`, `server_time_now`.
- `PseudoClient` API table: corrected method names (`say` → `privmsg`,
  `send_to` → `privmsg`/`notice`, `quit` → `exit`, `ident` → `username`);
  added missing `is_in_channel()`, `channels()`, `as_client()`.
- `Client` proxy properties: added `away`, `is_away`, `caps`, `has_cap()`.
- `Server / utility` section: added `make_msgid()`, `server_time_now()`,
  `sendto_channel_cap()`.
- Added dedicated `ophion_ircv3` companion package section documenting the
  IRCv3 helpers (tags, BATCH, LabeledResponse, MessageBuilder, etc.).

#### Discord bridge polish (2026)

**REHASH enable/disable transitions fixed** (`ircd/discordproc.c`):
`rehash_discord_bridge()` previously only re-sent configuration to an
already-running helper; it did not handle the cases where the bridge was
enabled or disabled across a REHASH.

- **enabled → disabled**: setting `enabled = no;` and sending REHASH now
  properly stops the discordd helper (`op_helper_close`) and quits all
  phantom IRC clients.  Previously the bridge kept running and the phantoms
  remained connected indefinitely.
- **disabled → enabled**: setting `enabled = yes;` and REHASHing now starts
  discordd and begins bridging immediately, without requiring an ircd restart.
- **enabled → enabled**: token/channel changes on rehash continue to work as
  before (config is re-sent to the running helper).

**`discordd.py` — `IrcdPipe` compatibility fixes**:
- `IrcdPipe.open()` no longer accesses the private `_stream_reader` attribute
  of `asyncio.StreamReaderProtocol`.  The reader is now created explicitly
  (`asyncio.StreamReader()`) and passed directly to the protocol, avoiding
  a CPython implementation detail that changed in Python 3.10.
- The write side no longer uses `asyncio.StreamWriter.__init__`, whose public
  constructor was deprecated in Python 3.10 and removed in 3.12.  The code
  now holds only the write transport and calls `transport.write()` directly.

**`discordd.py` — `send_message` rate-limit loop**:
`DiscordREST.send_message()` previously retried HTTP 429 responses
recursively; under sustained rate limiting this would exhaust the call stack.
Retries are now implemented as a `for` loop capped at 3 attempts.  After 3
consecutive 429 responses the message is dropped and a warning is logged.

**Documentation fix** (`doc/features/discord.txt`):
The "Discord edits/deletes in IRC" section incorrectly showed the edit
notification format as `* Alice ([edit] text)` with spurious parentheses.
The actual NOTICE format (from `handle_discordd_E`) is `* Alice [edit] text`.

#### Load balancer (PROXY v2) polish (2026)

**`listener.c` code quality improvements**

- `find_listener()` now delegates per-address comparison to a new static
  helper `listener_addrs_match()`, eliminating the multi-level `goto next`
  pattern and making each function independently readable.

- `proxy_v2_read_cb()` — the function that consumes the PROXY v2 binary
  header for `proxy = yes` listeners — received several comment and style
  cleanups:
  - The function-header comment now explicitly documents the MSG_PEEK
    re-arming strategy and the LOCAL / unknown-command pass-through path.
  - The consuming `recv()` call is now cast to `(void)` to make the
    intentional discard of its return value explicit.
  - The comment describing the UNSPEC / Unix-domain address fall-through
    path now also notes that D-line / throttle checks are skipped for that
    path (they were already bypassed by `accept_precallback` for trusted
    proxies, so no double-check is needed).
  - The end-of-function comment distinguishing LOCAL (0x00) from PROXY (0x01)
    now covers all non-PROXY command codes, not just 0x00.

**`newconf.c` comment improvement**

- `conf_begin_proxy_trusted()` now documents that a second `proxy_trusted{}`
  block in the same config file replaces the first rather than extending it,
  guiding operators to use multiple `ip =` lines within one block instead.

#### Server linking polish and certfp-only auth (2026)

**Certificate-fingerprint-only server links**

Server links can now be authenticated using a TLS certificate fingerprint alone,
with no `send_password` / `accept_password` required in either direction.  The
connecting peer still sends `PASS * TS 6 :<sid>` so that the TS version and SID
are carried over the wire; the literal `*` is treated as "no password" and the
certfp check is the sole credential.  The minimal config is:

```
connect "hub.example.net" {
    host = "203.0.113.1";
    port = 6900;
    hub_mask = "*";
    class = "server";
    flags = topicburst;
    fingerprint = "spki_sha512:<128 hex chars>";  /* sets ssl flag automatically */
};
```

The `fingerprint` directive automatically implies the `ssl` flag, so the TLS
upgrade is enforced without explicitly listing it under `flags`.

**Multi-method fingerprint comparison (`check_certfp_match`)**

The old `check_server()` compared the configured fingerprint string directly
against `client->certfp`, which is computed with the server-wide `certfp_method`.
If the configured fingerprint used a different method prefix (e.g. `spki_sha512:`
while the server default was `cert_sha256`), the comparison always failed.

A new static helper `check_certfp_match()` parses the method prefix from the
configured fingerprint, selects the matching slot in
`localClient->certfps[idx]`, and compares there.  Any fingerprint method is
now usable in a `connect{}` block regardless of the server-wide `certfp_method`
setting.  For remote peers without `localClient` (and as a fallback) the helper
falls back to `client->certfp`.

**Encrypted-password certfp bypass bug fixed**

The encrypted-password path inside `check_server()` performed a `break` out of
the candidate loop on a successful match, skipping the certfp check block that
follows.  Plaintext passwords correctly fell through, but encrypted ones did not,
meaning an operator could configure a certfp requirement that was silently ignored
for encrypted-password blocks.

Both paths now `continue` on failure and fall through on success so that the
certfp check is always enforced when configured.

**Config validation OR → AND fix**

The validation in `newconf.c` previously rejected a `connect{}` block if either
`send_password` or `accept_password` was missing *and* no certfp was configured.
The condition is now an AND: a block is only rejected when all three of
`send_password`, `accept_password`, and `fingerprint` are absent.

**`mo_connect` wallops notification**

`mo_connect` (operator-issued `CONNECT`) was not sending the wallops / remote
wallops notice that `ms_connect` (server-relayed `CONNECT`) already sent.
Operators on remote servers now receive the standard
`CONNECT <target> <port> from <oper>` wallops when a local oper issues the
command.

**Operator-notice IP placeholder fixed**

The operator notice emitted when a server connection attempt begins was
displaying a placeholder IP of `[@255.255.255.255]` for newly connected servers
whose address had not yet been resolved.  The notice now shows the actual IP
from `client_p->sockhost`.

**Code and comment cleanup**

- Stale `-orabidoo`, `--nenolod`, `-gnp` attributions removed from `s_serv.c`.
- `hunt_server` ratbox-era inputs/output/side-effects block replaced with a
  concise description.
- Nonsensical inline comments (`/* uh oh */`, `/* doesnt fit at all! */`,
  `/* cant ever exit... */`, `"doesnt duplicate"`) replaced with clear prose.
- `m_capab.c`: the `localClient == NULL` guard is now logged via `ilog` rather
  than silently handled with an unsigned comment; duplicate `GCAP` is also
  logged.
- `m_pass.c`: stale 1989-era attribution removed; function signature
  reformatted; `auth_user`/`pass` variable declaration cleaned up.

---

#### IRCv3 subsystem polish — version 0.14 (2026)

This release contains a comprehensive audit and fix pass across all IRCv3
subsystems, plus a user-visible fix for IRCX mode not activating when a client
authenticates as an IRC oper during connection registration.

**IRCX oper-up auto-activation**

When a client (e.g. mIRC) authenticates as an IRC operator via SASL *during*
connection registration, `oper_up()` promotes its message handler to
`OPER_HANDLER` before the connection burst finishes. The client then sends
`IRCX` after seeing it in `005`, but the old `ircx_msgtab` had
`mg_ignore` in the `OPER_HANDLER` slot, so the command was silently discarded
and the client never received `RPL_IRCX` (800) or entered IRCX mode.

Two complementary fixes:
- `ircx_msgtab[OPER_HANDLER]` is now `{m_ircx, 0}` so opers can send `IRCX`
  after gaining oper status.
- A new `umode_changed` hook (`hook_oper_up`) proactively sets IRCX/NAMESX
  flags and sends `RPL_IRCX` the moment a local client gains oper status,
  covering clients that oper up mid-session as well as SASL-during-registration
  flows where the `IRCX` command may already have been processed.

**IRCv3 labeled-response**

- `g_labeled_response_used` boolean now tracks whether a label was consumed by
  any outbound send during command handling.  An empty `ACK` is emitted in
  `parse.c` after `handle_command()` only when the label was *not* consumed,
  matching the IRCv3 spec requirement for commands that produce no output.
- `maybe_inject_label()` in `send.c` sets `g_labeled_response_used = true`
  when it injects a label tag, preventing a spurious extra ACK.
- `m_chathistory.c` saves/restores the labeled-response context around batch
  playback and marks the label consumed after the batch is sent, preventing a
  duplicate empty ACK after `CHATHISTORY` replies.

**IRCv3 cap-notify**

`mod_notify_clicaps()` in `ircd/modules.c` was rewritten to iterate
`lclient_list` and send `CAP NEW` / `CAP DEL` to each client individually,
using the client's own nick (or `"*"` for pre-registration clients) instead of
a broadcast with a static `"*"` nick.  This matches the IRCv3 cap-notify spec
requirement that the nick field reflect the client's current registration state.

**IRCv3 server-time**

Fixed a `%03uZ` format string mismatch in `cap_server_time.c`: the millisecond
value was cast to `int` but printed with `%u`, causing a compiler warning and
potential sign-extension on platforms where `int` is signed.  Changed to
`%03dZ` with an explicit `(int)` cast.

**IRCv3 chathistory — MSGREFTYPES**

`MSGREFTYPES` token in the `CHATHISTORY` ISUPPORT advertisement now includes
`msgid` in addition to `timestamp` (`"timestamp,msgid"`), accurately
advertising that `CHATHISTORY` `BEFORE`/`AFTER`/`AROUND` accept either
reference type.

**IRCv3 read-marker**

- Added ISO 8601 timestamp validation (`validate_markread_timestamp()`) that
  rejects malformed `timestamp=...` values before they are stored or relayed.
- Target keys are now normalised to lowercase (`irctolower` loop) before lookup
  and storage, preventing duplicate read-marker entries for the same target
  written with different case.

**IRCv3 message-tags — tag truncation**

Tag truncation in `ircd/msgbuf.c` now scans for the last `;` separator before
the truncation point and cuts there, ensuring the tag string is never severed
mid-tag (which would produce a malformed key without a value).

**IRCv3 message-tags — TAGMSG S2S forwarding**

`m_tagmsg` was sending an empty string as the parameter when forwarding a
user-to-user `TAGMSG` to a remote server (`sendto_one_prefix` with `"%s", ""`).
The target parameter is now correctly `":%s", target_p->name`.

**capability.c stats display**

`capability_index_stats()` had an unsigned-integer underflow when
`idx->highest_bit` wrapped to 0 after all 31 allocatable bits were used: the
`allocated` display showed `0 - 1 = 4294967295` and `remaining` showed a
similarly bogus value.  Both are now computed with an explicit guard for the
wrapped case.

**Python module bridge — `client.away` fix**

`_ircd_client_away` in `ircd/pymod.c` dereferenced `c->away` directly, but
`away` is a field of `struct User`, not `struct Client`.  Fixed to
`c->user->away` with a `c->user` null guard, preventing a crash when the Python
bridge queries the away status of a server pseudo-client.

---

#### Windows native support — MSVC / IOCP (2026)

Ophion now builds and runs on Windows natively using the **MSVC** toolchain
(Visual Studio 2019+). No compatibility layer, Cygwin, or MSYS2 is required.

**I/O model:** A dedicated `iocploop.c` backend implements the event loop on
top of Windows I/O Completion Ports (IOCP), replacing the POSIX `epoll` /
`kqueue` / `poll` path on Windows. IOCP is registered as a first-class
`op_eventloop_t` alongside the existing POSIX backends; the correct backend
is selected at compile time.

**Socket layer:** Winsock2 (`ws2_32`) and `mswsock` replace the BSD socket
API. The connection accept loop uses `AcceptEx` (from `mswsock`) to post
overlapped accepts, and all I/O operations use `WSARecv` / `WSASend` via
overlapped completion instead of `read` / `write`. `SIO_LOOPBACK_FAST_PATH`
is set on loopback sockets.

**Process model changes:**
- `fork()` / `setsid()` / `sigaction()` replaced with Windows equivalents
  (`CreateProcess`, `SetConsoleCtrlHandler`).  Daemonisation uses
  `FreeConsole()` and `CREATE_NO_WINDOW`.
- `getpwuid()` / `getpwnam()` stubs return the Windows login name via
  `GetUserName()`.
- Server uptime is measured with `GetTickCount64()` instead of `clock_gettime`.
- `pipe()` replaced with `CreatePipe()` for ssld/wsockd helper IPC.

**Module loading:** shared modules are `.dll` files loaded via `LoadLibraryA`
/ `GetProcAddress` instead of `dlopen` / `dlsym`.  The modules and extensions
directories work identically to the POSIX build.

**Features not available on Windows:**
- `io_uring` — Linux-only; pass `-Dio-uring=disabled` (auto-disabled).
- GeoIP (`libmaxminddb`) — not in vcpkg; pass `-Dgeoip=disabled`.
- `ssld` and `wsockd` helper daemons are not built on Windows; TLS and
  WebSocket support follow the same native IOCP path as the main daemon.

**Build:** see the Windows (MSVC) section of README.md for the full step-by-step
including wolfSSL cmake build, vcpkg dependencies, and `meson setup` flags.

---

#### Python module bridge — CPython stabilization (2026)

A comprehensive stabilization pass over `ircd/pymod.c` and
`python/ophion/__init__.py` addresses startup crashes, silent data-loss bugs,
and missing API coverage.

**Startup crash fix — SIGABRT in `_PyThreadState_Init`**

Ophion was aborting during startup on Python 3.12+ and 3.14 with a stack trace
rooted in `_PyThreadState_Init → Py_FatalError → abort()`.  The root cause was
that `Py_InitializeFromConfig()` received the ircd's own command-line flags
(e.g. `-f /etc/ophion/ophion.conf`) as Python arguments, which corrupted the
path-calculation machinery early in interpreter startup.  Three `PyConfig`
fields are now set before `Py_InitializeFromConfig()` is called:

- `config.parse_argv = 0` — prevents CPython from treating the ircd's argv as
  Python arguments (primary crash fix)
- `config.install_signal_handlers = 0` — prevents CPython from clobbering
  the ircd's SIGINT/SIGTERM handlers
- `config.pathconfig_warnings = 0` — converts path-configuration mismatches
  from fatal aborts into silently ignored warnings

**Improved error reporting**

`py_log_exception()` now includes the exception **type name** in every log
line, so operators see `Python error in hook handler: ValueError: invalid
client capsule` instead of just the bare message.  On Python 3.12+ the new
`PyErr_GetRaisedException()` API replaces the deprecated `PyErr_Fetch` /
`PyErr_NormalizeException` path, which itself could trigger the recursion-fatal
crash pattern under high call depth.

**Bug fix — timer leak on module unload**

`ophion.schedule()` and `ophion.schedule_once()` were writing to the `ophion`
*package's* `_ophion_timers` list instead of the calling user module's list.
`pymod.c`'s `register_timers_from_module()` reads from the user module's
namespace, so imperatively scheduled timers were never tracked for cleanup.
After module unload those timers continued firing and calling into freed Python
callables.  Both functions now inject the timer entry into the **caller's
module globals** via `inspect.currentframe().f_back.f_globals`, matching the
behaviour of the `@ophion.timer` decorator.

**Bug fix — double `find_channel_membership()` call**

`_ircd_pseudo_client_part()` called `find_channel_membership()` twice: once to
check membership and again inside `remove_user_from_channel()`.  The result is
now cached in a local pointer and passed directly, eliminating the redundant
hash lookup.

**Hook priority now honoured**

`get_or_create_hook_slot()` now accepts an `enum hook_priority` and calls
`add_hook_prio()` instead of always inserting at `HOOK_NORMAL`.
`register_hooks_from_module()` reads the third element of each hook tuple
(the priority string from `@ophion.hook(priority=...)`) and maps it via an
internal table:

  `"lowest"` → `HOOK_LOWEST`, `"low"` → `HOOK_LOW`, `"normal"` → `HOOK_NORMAL`,
  `"high"` → `HOOK_HIGH`, `"highest"` → `HOOK_HIGHEST`, `"monitor"` → `HOOK_MONITOR`

The priority applies when the hook slot is first created; subsequent modules
sharing the same trampoline are not affected.

**New hook data extractors**

Three new C extension functions are registered in `_ophion_ircd`:

- `hook_data_umode_changed(cap)` → `{'client': cap, 'oldumodes': int, 'oldsnomask': int}`
  — for the `umode_changed` hook, exposes the client and both old-mode bitmasks.
- `hook_data_channel_approval(cap)` → `{'client': cap, 'chptr': cap, 'target': cap,
  'approved': int, 'dir': int, 'modestr': str, 'error': str}`
  — for `channel_modes_set`; also extended `hook_data_set_approved()` to
  support write-back via `hook_data_channel_approval`.
- `hook_data_client_quit(cap)` → `{'client': cap, 'reason': str, 'orig_reason': str}`
  — for the `client_quit` hook.

**HookData — expanded hook coverage**

`HookData._unpack()` now routes the following additional hook names to their
correct struct extractors:

| Hook name | Struct extractor |
|---|---|
| `umode_changed` | `hook_data_umode_changed` |
| `channel_modes_set` | `hook_data_channel_approval` |
| `channel_knock` | `hook_data_channel_activity` |
| `client_quit` | `hook_data_client_quit` |

The `channel_modes_set` data dict also exposes a `channel` key as an alias for
`chptr` for consistency with the rest of the API.

**New `Client.is_registered` property**

`client.is_registered` returns `True` when `IsPerson()` holds — i.e. the
client has completed `NICK`/`USER` registration and is a fully registered IRC
user.  Returns `False` for servers, unregistered connections, and
service-only pseudo-clients that have not gone through registration.

**ucmd buffer expansion**

The command-name buffer in `py_cmd_dispatch()` was expanded from 32 to 64
bytes as a cheap safety margin.

---

#### Python module bridge — second-wave API improvements (2026)

The `ophion` Python package has been substantially extended with new C extension
functions and Python-layer wrappers.

**Critical bug fix — `data.approved` write-back**

Setting `data.approved = 0` inside a `@ophion.hook` handler now correctly
blocks the underlying action.  Previously the assignment only modified the
Python cache dict; the C dispatch loop reads `hook_data_*.approved` from the
C struct directly after calling Python, so the block was silently ignored.
A new `_ircd.hook_data_set_approved(cap, hook_name, value)` C function selects
the correct struct type by hook name and writes into C memory.  The following
hooks support a writable `approved` field:
  - `privmsg_channel`, `notice_channel`, `tagmsg_channel`
  - `privmsg_user`, `notice_user`
  - `doing_whois`, `doing_whois_global`, `server_introduced`,
    `channel_ban`, `can_kick`

**New channel operations**

- `channel.kick(target, reason="Requested", kicker=None)` — broadcast a KICK
  line to all local members, propagate to linked servers via S2S, and remove
  the user from the channel membership list.  Accepts a `Client` proxy or nick
  string; `kicker=None` uses the server itself as the kicker source.
- `channel.invite(target)` — record an invite in the channel's `invites` list
  and the user's `invited` list, then notify the target with an INVITE message.
  Accepts a `Client` proxy or nick string.  Only local targets are supported.
- `channel.local_members()` — return `Client` proxies for locally connected
  members only by iterating `ch->locmembers` instead of the full network-wide
  member list.  Significantly more efficient when only local sends are needed.

**New channel properties**

- `channel.ts` — channel creation timestamp (`channelts`, Unix epoch).
- `channel.topic_info` — `"nick!user@host"` string of the last topic setter.
- `channel.topic_time` — Unix timestamp when the topic was last set.

**New client properties**

- `client.realhost` — original hostname before any dynamic vhost spoofing
  (`orighost` field on `struct Client`).
- `client.ts` — nick timestamp (`tsinfo`).
- `client.hostmask` — convenience property returning `"nick!user@host"`.
- `client.userhost` — convenience property returning `"user@host"`.

**Channel privilege manipulation (for service/bot pseudo-clients)**

- `pseudoclient.op_in(channel)` — give `+o` in the named channel; broadcasts
  `MODE +o` locally and propagates to linked servers.
- `pseudoclient.deop_in(channel)` — remove `+o`/`+q`; broadcasts `MODE -o`
  (or `-qo` if the client also holds `+q`).

**Server-level utilities**

- `ophion.uptime()` — integer seconds the server has been running.
- `ophion.uptime_str()` — human-readable string, e.g. `"3d 2h 14m 07s"`.
- `ophion.broadcast(text)` — send a raw IRC protocol line to every locally
  connected user (wraps `sendto_one` over `lclient_list`).

**m_example.py (v0.4)**

- `PYINFO` default view now shows server uptime and a network summary
  (total users, local users, channel count).
- `PYSET TOPIC` uses `client.hostmask` instead of a manual format string.
- `PYSET VHOST` shows the real hostname alongside the new vhost.
- New `PYSET KICK <#channel> <nick> [reason]` subcommand demonstrates
  `channel.kick()`.

---



- **Crash under network outage (`python_modules/m_news.py`)**: when external
  RSS feeds became unreachable, `_refresh_all()` spawned one thread per source
  (19 threads) with each blocked for up to 30 s waiting on a subprocess
  timeout.  The timer fired again before those threads finished, layering
  another 19 threads on top.  Once the OS thread limit was hit, the next
  `threading.Thread.start()` raised an unhandled `RuntimeError` that propagated
  through the Python bridge and crashed the ircd process.

  Fixed by adding a per-key `_in_flight` set (guarded by `_cache_lock`).
  `_refresh_key()` now no-ops immediately if a fetch is already in progress
  for that source.  At most one thread per source can exist at any time
  regardless of how many timer cycles pile up during a network outage.

- **JSON config file (`etc/news.conf`)**: module configuration is now stored
  in a proper JSON file at `<prefix>/etc/news.conf` rather than edited inline
  in the module source.  The file is created by `setup.py --mode manage` or
  written manually.  Missing keys fall back silently to built-in defaults;
  unknown keys are ignored.  The config is loaded once at `modinit()`.

- **`/MODUNLOAD m_news.py` and `/MODRELOAD m_news.py`** now work correctly.
  Previously the module name was tracked without the `.py` extension internally,
  causing the unload/reload lookup to fail with "module not loaded".

---

#### EVENT USER MODE — static buffer corruption (2026)

`h_event_umode_changed` in `modules/m_ircx_event.c` called `format_umodes()`
twice in the same expression:

```c
const char *newmodes = format_umodes(source_p->umodes);   // → static buf
op_strlcpy(oldstr, format_umodes(data->oldumodes), ...);  // overwrites static buf
// newmodes now points to the old mode string
```

`format_umodes` returns a pointer into a `static char buf[64]`.  The second
call to populate `oldstr` overwrote the buffer that `newmodes` was still
pointing into, making both the before and after fields identical in the emitted
event:

```
EVENT USER MODE kain +Zailoswx (was +Zailoswx)   ← was wrong; modes were not different
```

Fixed by copying both results into separate `char[64]` local arrays before
either call can clobber the other:

```c
char newstr[64], oldstr[64];
op_strlcpy(newstr, format_umodes(source_p->umodes),  sizeof(newstr));
op_strlcpy(oldstr, format_umodes(data->oldumodes),   sizeof(oldstr));
```

---

#### INFO and STATS m cleanup (2026)

**INFO (`m_info.c`)** — The compile-time constants table (`m_info.h`,
`MyInformation[]`) has been removed. Those build-path and OS-level values
added noise and went stale quickly. The command now sends:

- Copyright and credits text (unchanged)
- Build date and server uptime (unchanged)
- For IRC operators: the full runtime configuration table, reflecting live
  values from `ConfigFileEntry`, `ConfigChannel`, and `ConfigServerHide`
- For IRC operators: the libop version string

The operator config table uses `INFO_*` output type constants (replacing the
old `OUTPUT_*` names) and is organised into labelled sections (General,
Client behaviour, Flood/rate limiting, Operator settings, Bans, Logging,
Server notices, Server hiding, Channels, TS/server linking, STATS
visibility).

**STATS m** — Commands that have received no traffic (client count, server
count, and byte count all zero) are now omitted from the output. Previously
every registered command appeared regardless of whether it had ever been
called, making the list hard to read on a fresh or lightly-loaded server.

#### SNI per-listener server identity and MOTD (2026)

A `listen{}` block can now present a distinct server identity to clients
connecting through it, making the IRC session fully consistent with the TLS
certificate they received.

**New `listen{}` directives:**

| Directive | Type | Description |
|-----------|------|-------------|
| `sni_name = "hostname";` | string | Hostname matched in the TLS SNI extension. When set, IRC welcome numerics show this name instead of the global `me.name`. |
| `ssl_cert = "path";` | string | PEM certificate (chain) served to clients whose TLS ClientHello SNI matches `sni_name`. |
| `ssl_key  = "path";` | string | PEM private key for the per-listener certificate. |
| `motd_file = "path";` | string | MOTD text file served to clients on this listener. Falls back to the global MOTD when absent; effective immediately on `REHASH`. |

**What `sni_name` controls at the IRC level:**

| Numeric | Field changed |
|---------|--------------|
| `002` RPL_YOURHOST | Server name in `"Your host is sni.example.com[…]"` |
| `004` RPL_MYINFO | First parameter (server name) |
| `312` RPL_WHOISSERVER | Server shown for local clients in `/WHOIS` |
| `375` RPL_MOTDSTART | Server name in MOTD header |

Clients on listeners without `sni_name` continue to see the global `me.name`
unchanged.  Remote servers and server-to-server traffic are unaffected.

**Security:** `sni_name` is validated at config load time with
`valid_hostname()`.  Values containing newlines, control characters, or other
characters not permitted in IRC hostnames are rejected with a warning; the
listener is still created using the global server name.

**Example:**

```
listen {
    sslport   = 6697;
    ssl_cert  = "etc/irc2.pem";
    ssl_key   = "etc/irc2.key";
    sni_name  = "irc2.example.com";
    motd_file = "etc/irc2.motd";
};
```

**Test coverage:** `tests/test_sni_listener.py` verifies all IRC numerics
and the per-listener MOTD against a live server instance.

---

#### discordd Python rewrite (2026)

- **`discordd/discordd.py`**: the Discord Gateway bridge daemon has been
  rewritten in Python, replacing the C implementation entirely.

  Improvements over the former C daemon:

  | Area | C daemon | Python daemon |
  |------|----------|---------------|
  | JSON parsing | Hand-rolled `strstr` scanner — silently wrong on nested objects and escaped chars | `json.loads()` — correct by spec |
  | Event loop | `select()` with blocking `sleep()` — ircd commands dropped during reconnect waits | `asyncio` — fully non-blocking |
  | REST connections | New TCP+TLS handshake per message | `aiohttp.ClientSession` — persistent connection pool |
  | Rate limiting | None — messages silently lost on HTTP 429 | `X-RateLimit-*` headers tracked; automatic retry |
  | Reconnect | Immediate every 5 s unconditionally | Exponential backoff: 1 → 2 → 5 → 10 → 30 → 60 s |
  | Heartbeat | Inline in event loop body | Independent `asyncio.Task` — never blocked by I/O |
  | WebSocket | Hand-rolled framing — fragmented messages silently discarded | `websockets` library — full RFC 6455 |
  | Message richness | Content only | Content + reply context + attachments + stickers |

  Runtime requirements (not checked at build time):
  ```sh
  pip3 install 'websockets>=12.0' 'aiohttp>=3.9'
  ```

  Wire protocol additions:
  - `I` line: relays `!identify` commands from Discord users to NickServ.
  - `E` line now includes `user_id` and `nick` fields (was content-only).

#### Build hardening (2026)

- **Link-time optimisation** (`b_lto=true`): LTO is now on by default.
  Pass `-Db_lto=false` for faster debug/CI builds.

- **Full RELRO + BIND_NOW** (`-Wl,-z,relro -Wl,-z,now`): all GOT
  entries are made read-only after startup, preventing GOT overwrite
  attacks.

- **Non-executable stack** (`-Wl,-z,noexecstack`): PT_GNU_STACK marked
  NX on all ELF outputs.

- **Dead section elimination** (`-ffunction-sections -fdata-sections
  -Wl,--gc-sections`): unreachable functions and data are discarded at
  link time, reducing binary size.

- **Stack-clash protection** (`-fstack-clash-protection`): large stack
  allocations are probed to prevent stack-clash attacks.

- **PLT elimination** (`-fno-plt`): shared library calls are resolved
  via direct GOT dereference, removing PLT as a ROP gadget source.

- **Intel CET** (`-fcf-protection=full`): shadow-stack and
  indirect-branch tracking enabled on x86; silently no-op on other
  architectures.

- **FORTIFY_SOURCE 3**: upgraded from level 2 to level 3 (GCC 12+ /
  glibc 2.34+), adding bounds-checked `printf`/`read` variants.
  Falls back to level 2 on older toolchains.  Uses
  `-Wp,-U_FORTIFY_SOURCE` to avoid redefinition warnings from system
  headers.

- **New diagnostic flags**: `-Wvla`, `-Wimplicit-fallthrough`,
  `-Wnull-dereference`, `-Wduplicated-cond`, `-Wshadow`.

- **Build summary** (`meson setup`): now reports RELRO+BIND_NOW, stack
  clash protection, and Intel CET status alongside existing PIE/LTO/FORTIFY.

#### mbedTLS removal (2026)

- **`libop/src/mbedtls.c`** and **`libop/src/mbedtls_ratbox.h`** deleted.
  The mbedTLS backend was compiled in but never activated (`HAVE_MBEDTLS`
  was never set by the build system).  wolfSSL is and has always been the
  sole TLS provider; the dead code was removed to reduce the attack surface
  and maintenance burden.

#### wolfSSL toolchain (2026)

- **`ophion-mkdhparam`** (`tools/mkdhparam.c`): new built-in DH parameter
  generator using wolfCrypt.  By default it instantly emits a pre-computed
  RFC 3526 / RFC 7919 FFDHE safe-prime group — no prime-search delay.
  Supports 2048, 3072, and 4096-bit groups.  A `-generate` flag triggers
  wolfCrypt prime generation for sites requiring unique parameters; prime
  generation is capped at 3072-bit (wolfCrypt limitation).
  Installed as `ophion-mkdhparam` in the bin directory.

  ```sh
  ophion-mkdhparam -bits 2048 -out etc/dh.pem
  ophion-mkdhparam -bits 3072 -generate -out etc/dh3072.pem
  ```

- **Renamed `libop/src/wolfssl.c`**: wolfSSL TLS backend source file
  renamed to match the library it wraps.

- **Setup script** (`tools/setup.py`): DH parameter generation uses
  `ophion-mkdhparam`; fingerprint computation uses `ophion-mkfingerprint`;
  certificate generation uses the `wolfssl` CLI.

- **Documentation** (`doc/reference.conf`, `README.md`, `doc/features/*`):
  all tooling instructions updated to use `ophion-*` and `wolfssl`.

#### Python module API extensions (2026)

- **Timer/scheduler API** (`ircd/pymod.c`, `python/ophion/__init__.py`):
  Python modules can now schedule periodic and one-shot callbacks using the
  same `op_event_add` / `op_event_addonce` infrastructure used by the C core.

  Decorator style:
  ```python
  @ophion.timer(interval=300, name="stats_report")
  def report_stats():
      ophion.log("running stats report")
  ```

  Imperative style (from `modinit()` or any handler):
  ```python
  ophion.schedule("nick_enforce", enforce_nicks, interval=30)
  ophion.schedule_once("startup_msg", greet_opers, delay=5)
  ophion.cancel_timer("nick_enforce")
  ```

  Up to 64 distinct named timers are supported simultaneously across all
  loaded Python modules.  All timers registered by a module are automatically
  cancelled when that module is unloaded, eliminating dangling callbacks.
  The `_ircd.schedule`, `_ircd.schedule_once`, and `_ircd.cancel_timer`
  low-level entry points are also directly accessible for advanced use.

- **Mutable Client and Channel API** (`ircd/pymod.c`, `python/ophion/__init__.py`):
  Python modules previously exposed read-only views of Client and Channel
  objects.  Three mutating methods have been added to `Client` and one to
  `Channel`:

  | Method | Description |
  |--------|-------------|
  | `client.set_suser(account)` | Set (or clear with `""`) the services account; fires `h_account_login` hook |
  | `client.set_vhost(host)` | Change displayed hostname; broadcasts CHGHOST/QUIT+JOIN as needed |
  | `client.disconnect(reason)` | Disconnect a local client; pointer is invalid afterwards |
  | `channel.set_topic(text, setter=…)` | Set channel topic and notify local members |

  All mutating methods enforce safety checks: `set_suser` and `set_vhost`
  are restricted to local clients (remote mutation causes S2S desync),
  hostnames are validated with `valid_hostname()`, account names are bounded
  to `NICKLEN`, and disconnect reasons are truncated to 512 bytes.

  Example — auto-vhost on account login:
  ```python
  @ophion.hook("account_login")
  def on_login(data):
      if data.source_p and data.account_name:
          try:
              data.source_p.set_vhost(f"{data.account_name}.users.example.net")
          except ValueError:
              pass
  ```

  The `python_modules/m_example.py` example module has been updated with a
  new `/PYSET VHOST|TOPIC|SUSER` command and a repeating heartbeat timer to
  demonstrate all new capabilities.

#### Python 3 module support (2026)

- **Loadable Python modules** (`ircd/pymod.c`, `python/ophion/__init__.py`):
  IRC modules can now be written in Python 3 and placed in
  `{prefix}/modules/python/`.  Python modules have the same capabilities as
  compiled C `.so` modules: they can register IRC commands with all six
  handler slots (unregistered, user, rclient, server, encap, oper) and attach
  to the hook system.

  The decorator-based API mirrors C module conventions:

  ```python
  import ophion

  @ophion.command("HELLO", handlers=["user", "oper"], min_params=0)
  def cmd_hello(client, parc, parv):
      client.notice("Hello from Python!")

  @ophion.hook("channel_join")
  def on_join(data):
      ophion.log(f"{data.client.name} joined {data.chptr.name}")
  ```

  The `ophion` package exposes `Client` and `Channel` proxy objects,
  `find_client()`, `find_channel()`, `sendto_one()`, `sendto_channel()`,
  `log()`, `snote()`, and the `me` singleton (`.name`, `.id`).  Hook data
  is unpacked automatically via `HookData` based on hook name.

  Python is an **optional** dependency.  When Python 3 development headers
  are absent at configure time (or `-Dpython=disabled` is passed to meson)
  the build proceeds cleanly with all Python paths compiled out; no `#ifdef`
  noise bleeds into the rest of the codebase.

  Load/unload syntax is identical to C modules:
  ```
  /modload m_example.py
  /modunload m_example.py
  ```

  A working example module (`python_modules/m_example.py`) is included in
  the source tree.

#### stability and crash fixes (2026)

- **STARTTLS socket leak and state corruption** (`modules/m_starttls.c`):
  when `start_ssld_accept()` returned NULL (ssld exited between the
  `get_ssld_count()` check and the actual call — a TOCTOU window), both
  ends of the newly-created socketpair were leaked and the client was left
  in a broken state: it had already received `RPL_STARTTLS` and expected a
  TLS handshake that would never arrive.  Fixed by closing both FDs and
  calling `exit_client()` on the stranded client.

- **Buffer overflow in capability index list** (`ircd/capability.c`):
  `capability_index_list()` accumulated capability names into a fixed
  512-byte buffer using unbounded `sprintf()` in a loop.  With up to 32
  capabilities at ~17 bytes each the buffer could be exceeded.  Replaced
  with a bounds-checked `memcpy` loop that stops at the buffer limit.

- **`sprintf` → `snprintf` in KILL and RESTART handlers**
  (`modules/core/m_kill.c`, `modules/m_restart.c`): two `sprintf` calls
  used unbounded format strings.  In `ms_kill` the remote-server reason
  was not bounded before being formatted into a 512-byte static buffer.
  All instances converted to `snprintf`.

- **NULL pointer dereferences from `sqlite3_column_text`**
  (`ircd/services_db.c`): `sqlite3_column_text()` returns NULL for SQL
  NULL column values or on OOM; the account and properties loading loops
  passed these results directly to radixtree lookups (`strlen(NULL)` crash).
  Added NULL guards in the two affected loops.

- **libop I/O backend crash vectors** (`libop/src/`): use-after-free in
  `op_linebuf_flush()`, bad-refcount guard in `op_linebuf_unref()`, silent
  data loss in `zstd_recv_decompress()`, double-compression on transport
  EAGAIN retry, and two crash paths in the epoll and io_uring backends
  are all fixed.

- **Heap corruption in DNSBL and SSL/WebSocket daemon teardown**
  (`ircd/`): use-after-free in `free_ssl_daemon()` / `free_wsockd_daemon()`
  and heap corruption in `unref_dnsbl()` fixed.  Transport-pending stall
  and hook use-after-free under module unload also resolved.

- **Python module bridge: reference leaks in hook data extractors**
  (`ircd/pymod.c`): the seven `hook_data_*` C functions that unpack IRC hook
  data into Python dicts used `Py_DECREF` on objects that could be `NULL` on
  early-exit error paths, causing refcount underflow and silent interpreter
  state corruption.  All affected paths now use `Py_XDECREF`; each function
  also gains an explicit `if (!dict) return NULL;` guard immediately after
  `PyDict_New()` so subsequent `PyDict_SetItemString` calls are never reached
  with a NULL dict.

- **Python module bridge: NULL guards for all fallible Python API calls**
  (`ircd/pymod.c`): every `PyDict_New()`, `PyList_New()`,
  `PyUnicode_FromString()`, `PyLong_FromLong()`, and `PySys_GetObject()`
  call now has an explicit NULL check so that OOM or interpreter errors
  propagate cleanly instead of dereferencing NULL.  Affected sites:
  `py_cmd_dispatch` (parv list allocation), `get_or_create_hook_slot`
  (handler list — slot is released and -1 returned on failure),
  `register_commands_from_module` (dispatch-table key and per-slot cleanup
  entry both guarded), `register_hooks_from_module` (slot tracking tuple
  guarded), `pymod_load` (sys.path insert, state list allocation — bails out
  and frees state on any failure), and `pymod_init` (command dispatch table,
  sys.path insert).

#### startup banner (2026)

- **I/O backend and feature summary at startup** (`ircd/ircd.c`): a third
  line is now printed immediately after `op_lib_init()` when the server
  starts, listing the active I/O backend (epoll, io_uring, kqueue, …) and
  any optional features compiled in (zstd, sctp, zlib, wolfssl):

  ```
  starting ophion-1.x ...
  libop version: 20260101 - wolfSSL x.y.z ...
  I/O backend: epoll | optional features: zstd wolfssl
  ```

#### server-link transport (2026)
- **MessagePack framing for S2S links** (`ircd/msgpack_link.c`,
  `modules/m_startmsgpack.c`): server-to-server links can now negotiate
  binary MessagePack framing via the `MSGPACK` server capability and
  `STARTMSGPACK` handshake command.  Once both ends agree, all subsequent
  bytes are 4-byte-length-prefixed MessagePack frames containing
  `fixarray(3) [origin|nil, command, [params…]]` rather than
  `\r\n`-delimited plain text.  No external library required.  Mutually
  exclusive with zstd compression (msgpack is not activated if zstd is
  already active on the same link).
- **zstd stream compression for S2S links** (`ircd/zstd_link.c`,
  `modules/m_startcompress.c`): server-to-server links can negotiate
  zstd stream compression via the `ZSTD` server capability (advertised
  only when built with `libzstd`) and `STARTCOMPRESS` handshake command.
  Enable per connect-block with `compressed;`.  Uses
  `ZSTD_compressStream2` / `ZSTD_decompressStream` for streaming
  operation.
- **Channel state desync detection and repair** (`modules/m_hashcheck.c`):
  servers that advertise `CAP_HASHCHECK` broadcast an `ENCAP * HASHCHECK
  #chan <hash> <ts>` digest every 60 seconds.  If a peer's hash does not
  match, it sends `ENCAP <server> RESYNC #chan` to request a full
  single-channel reburst (SJOIN + bans + TB + MLOCK).
  `burst_channel_one()` helper added to `ircd/s_serv.c`.
- **Channel mode sequence counter** (`include/channel.h`,
  `ircd/chmode.c`): `uint64_t mode_seq` added to `struct Channel` and
  incremented on every mode change.  Groundwork for future `CAP_MSEQ`
  ordered-mode protocol.

#### DNS resolver (2026)

- **In-house async DNS resolver** (`ircd/res.c`): the BSD-heritage DNS
  resolver (`ircd/reslib.c` — a verbatim fork of 4.3BSD libresolv from 1985,
  plus a thin wrapper layer in the old `ircd/res.c`) has been completely
  rewritten as a single self-contained implementation.  No external resolver
  library is required.

  The legacy code carried unsafe C bitfield structs for DNS header parsing
  (layout is implementation-defined), exported internal wire-format functions
  (`irc_dn_*`, `irc_ns_*`, `IRC_NS_GET16/32`) as public headers, and had no
  forward-confirmed reverse DNS support.  All of these issues are resolved in
  the new implementation.

  Key properties of the new resolver:
  - **Architecture-safe DNS header parsing** — byte-level `hdr_u16` /
    `hdr_put_u16` accessors replace bitfield structs and the
    `IRC_NS_GET16/PUT16` macro hacks.
  - **Self-contained label codec** — `dns_name_encode`, `dns_name_decode`,
    `dns_name_skip` replace the three-layer `irc_res_mkquery` →
    `irc_ns_name_compress` → `irc_dn_expand` call chains; the decoder
    includes a compression-pointer loop guard (max 16 hops).
  - **Forward-confirmed reverse DNS (FcRDNS)** — a PTR reply automatically
    triggers an A/AAAA forward query for the resolved hostname; the hostname
    is only accepted if the forward query resolves back to the original IP.
    This prevents hostname spoofing during client connection.
  - **Nameserver health tracking** — `ns_failures[]` per server; `choose_ns`
    prefers servers with no recent failures, falling back to rotating.
  - **Exponential-backoff retry** — initial timeout 4 s, doubles each retry
    (4 → 8 → 16 s), then fires a NULL callback.
  - **Reads `/etc/resolv.conf`** — `nameserver`, `domain`, and `search`
    keywords are honoured; falls back to `127.0.0.1` if the file is absent.
  - **Public API unchanged** — `gethost_byname_type`, `gethost_byaddr`,
    `build_rdns`, `init_resolver`, `restart_resolver` and the
    `DNSQuery`/`DNSReply` callback protocol are identical to before.
    `dns.c`, `authproc.c`, and `s_newconf.c` required no changes.

  Removed: `ircd/reslib.c` (1212 lines), `include/reslib.h`.
  Net change: −2091 lines, +806 lines.  License: GPL-2.0-or-later.

- **`doc/reference.conf` refreshed for Ophion/IRCX** — the connect{} block
  flags table now documents `compressed` (enables CAP_ZSTD / STARTCOMPRESS
  zstd stream compression) and `sctp` (experimental SCTP transport).  Notes
  clarify that `msgpack` framing is auto-negotiated and needs no connect flag.
  The dead `compression_level` directive (old charybdis zlib; not parsed in
  Ophion) has been replaced with an explanatory comment about zstd's
  compile-time level setting.

#### ban persistence (2026)

- **In-process SQLite ban storage** (`ircd/bans_db.c`, `include/bans_db.h`):
  the legacy `bandb` helper subprocess and its letter-coded IPC protocol
  (`bandbi`) have been replaced by a direct SQLite3 connection opened inside
  the ircd process itself, matching the approach already used by
  `ircd/services_db.c` for nick/channel registration.

  The old architecture ran a separate `bandb` process that communicated with
  the ircd over a Unix socket pair using single-letter commands (`A`dd,
  `D`elete, `L`oad).  Race conditions during network bursts, the cost of
  fork/exec on every start, and the complexity of keeping the pending-write
  list consistent across crashes were the main pain points.

  The new layer (`bans_db_*`) is synchronous and in-process:
  - Five SQLite tables (`kline`, `dline`, `xline`, `resv`, `gag`) with an
    identical column layout: `mask1`, `mask2`, `oper`, `reason`, `set_at`,
    `perm`, `expire_at`.
  - Duplicate `(mask1, mask2)` pairs are replaced atomically via
    `INSERT OR REPLACE`, so callers never need to check for prior existence.
  - The database is opened in WAL mode (write-ahead logging) so concurrent
    reads during a write are non-blocking.
  - One prepared statement per operation per ban type (15 total) is
    pre-compiled at startup and reused, avoiding repeated SQL parsing.
  - `bans_db_apply_all()` — called by `rehash_bans()` on `REHASH BANS` or
    `SIGUSR2` — clears the in-memory ban lists then replays every row from
    the database, ensuring the live state is always consistent with the DB.

- **`bandb/` directory removed**: the `bandb/` source tree has been deleted
  entirely.  The old `bandb` and `bantool` executables, the `rsdb` helper
  library, the `bandbi.c` IPC code, and the SQLite amalgamation files it
  contained have all been removed.  The ircd links against the system
  `sqlite3` library directly (via `sqlite3_dep` in `ircd/meson.build`),
  so no in-tree copy of the amalgamation is needed.

- **Stress-tested**: `tests/test_bans_db.py` provides a 42-section suite
  covering all five ban types, persistence through REHASH, duplicate
  suppression, concurrent writes from multiple opers, 500-entry large-DB
  REHASH, writes-concurrent-with-REHASH, cross-type isolation, and wildcard
  mask storms.  All 42 sections pass.

- **ircd.conf** changes required for the new layer:
  - `use_propagated_bans = no;` in `general{}` (or omit the `BAN` server
    capability) when running a single server — without this the KLINE and
    XLINE commands reject permanent bans with "Cannot set a permanent global
    ban".  Multi-server networks that propagate bans via the `BAN` command
    should leave this at its default (`yes`).
  - The `oper:ban` privilege must be present in any privset that should be
    allowed to set RESV bans (and K/D/X-lines).  It is included in the
    example `admin` and `global_op` privsets in `doc/reference.conf`.

#### stability and backpressure (2026)
- **Transport mode state machine** (`ircd/zstd_link.c`, `ircd/msgpack_link.c`):
  all four link-transport activation functions now enforce mutual exclusion at
  the function level.  Attempting to activate zstd on a msgpack-active link (or
  vice versa) calls `exit_client()` immediately with reason "Transport state
  machine violation" and logs a `L_SERVER` error.  `doc/technical/link-transport-state-machine.txt`
  documents the state diagram, invariants, and valid transition table.
- **Server-link sendq hard cap** (`ircd/send.c`): new `general{}` config knobs
  `server_max_sendq` (default 10 MiB) and `server_sendq_warn_percent` (default
  75%).  If a server's outbound send-queue exceeds `server_max_sendq` bytes the
  link is dropped via `dead_link()` before memory pressure becomes critical.
  A warning is logged at the `server_sendq_warn_percent` threshold on every
  flush attempt above it.  Set `server_max_sendq = 0;` to disable.

#### libop type-safety audit (2026)

Five systematic passes over the entire libop source tree correcting type
mismatches, signed/unsigned mixing, and dead code:

**Pass 1** — base64, block allocator, fake writev, patricia dead code:
- `op_base64_encode` / `op_base64_decode` (`libop/src/base64.c`): `int buflen`
  changed to `size_t`; added overflow guard (`encoded_len > buflen` check)
  before writing the result to prevent silent truncation.
- `op_bh_free` return type changed from `int` to `void` — the function never
  returned a meaningful value.
- `op_fake_writev` (`libop/src/fake_writev.c`): added explicit `(int)` cast on
  the per-vector length to silence signed/unsigned truncation warning.
- `patricia.h`: removed a dead `#if 0 … #endif` block that had been excluded
  from compilation since the patricia trie was removed.

**Pass 2** — I/O stub errors, dead paths, dictionary/radixtree sizes:
- `epoll_stubs.c` / `select_stubs.c`: stub implementations that silently
  returned `0` on unsupported platforms now set `errno = ENOSYS` and return
  `-1`, making failure explicit to callers.
- `select.c`: removed a bogus `NOTREACHED` assertion in the timeout path that
  was reachable under normal conditions.
- `linebuf.c`: removed dead NULL check immediately after `op_bh_alloc()`;
  `op_bh_alloc` aborts on OOM so the returned pointer is never NULL.
- `op_dictionary_size` / `op_radixtree_size`: return type changed from
  `unsigned int` to `size_t` to match the range of possible collection sizes
  and avoid truncation on 64-bit platforms.

**Pass 3** — helper open() check, dead field, inet address sizing:
- `helper.c`: added error check on `open("/dev/null")` — previously the FD
  was silently used even if the open failed.
- `helper.c`: removed an unused `path` field from the helper process struct
  that was set but never read.
- `op_inet_ntop` / `op_inet_sock_ntop` and their static helpers (`inet_ntop4`,
  `inet_ntop6`): `unsigned int` size parameters changed to `size_t` throughout,
  including the cast inside `inet_ntop6` that was being narrowed on 64-bit
  systems.

**Pass 4** — shift UB, ignored return value, free-vs-op_free:
- `commio-int.h`: `URING_F_PENDING` macro changed from `(1<<16)` to
  `(1U<<16)` — shifting into the sign bit of a signed `int` is UB in C.
- `kqueue.c`: added `(void)` cast on the return value of the `kevent()` call
  used for `EV_DELETE`; the return was silently discarded, triggering
  `-Wunused-result`.
- `op_lib.c`: replaced a bare `free()` call with `op_free()` for consistency
  with the rest of libop's allocation convention.

**Pass 5** — rawbuf, linebuf, radixtree, tools string helpers:
- `tools.c` (`op_free_dlink_node`): bare POSIX `assert()` replaced with
  `lop_assert()` — the library's own assertion macro hooks into its logging
  and restart infrastructure; bare `assert` does not.
- `tools.c` (`op_snprintf_append`, `op_snprintf_try_append`): `int orig_len =
  (int)strlen(str)` narrowed the `size_t` return of `strlen` to `int` (UB for
  strings > `INT_MAX`).  Changed to `size_t orig_len = strlen(str)` throughout;
  all downstream comparisons and the `vsnprintf` size argument updated to use
  `size_t` arithmetic.  The overflow truncation check in `try_append` corrected
  from `> (int)(len - 1)` to `>= len`.
- `radixtree.c` (`op_radixtree_retrieve`, `op_radixtree_add`): `int keylen`
  changed to `size_t keylen` to avoid narrowing the `size_t` return of
  `strlen`.  Removed the `(int)sizeof(stackbuf)` cast on the size comparison;
  added `(size_t)(cur->nibnum / 2)` casts on the nibnum/keylen comparisons
  (`nibnum` remains `int` because `-1` is its sentinel leaf value).
- `rawbuf.c` / `op_rawbuf.h`: `_rawbuf::len` and `_rawbuf_head::{len,written}`
  changed from `int` to `size_t`.  The `lop_assert(rb->len >= 0)` defensive
  check removed — unsigned cannot be negative.  The writev consume loop now
  uses a local `size_t sxret` (promoted from the checked positive return value)
  to eliminate signed/unsigned mixing.  `op_rawbuf_append` and `op_rawbuf_get`
  parameter `int len` → `size_t len`; `op_rawbuf_length` return type `int` →
  `size_t`.  Headers updated to match.
- `op_linebuf.h` / `linebuf.c`: `buf_line_t::refcount` changed from `int` to
  `unsigned int`; removed the now-trivially-true `lop_assert(refcount >= 0)`.
  `buf_head_t::alloclen` changed from `int` to `size_t`.
  `buf_head_t::numlines` changed from `int` to `unsigned int`.
  `buf_head_t::writeofs` changed from `int` to `size_t`; all five arithmetic
  sites in the flush path updated with `(size_t)bufline->len` casts to keep
  the subtraction in the unsigned domain (`bufline->len` remains `int` as it
  participates in `ssize_t` arithmetic with network read lengths).

---

#### performance (2026)
- **Eliminated patricia trie library**: the `op_patricia` trie has been
  removed from libop entirely.  All three former use sites are now served
  by faster, more cache-friendly structures:
  - `ircd/reject.c` — reject-IP tracking: 4 096-slot open-addressing hash
    table (FNV-1a, tombstone deletion), O(1) lookup/insert/remove with no
    heap allocation per entry.
  - `ircd/s_conf.c` / `ircd/class.c` — per-class CIDR connection limits:
    512-slot masked-address hash table per class.  The client IP is masked
    to the configured `cidr_ipv4_bitlen`/`cidr_ipv6_bitlen` before hashing,
    so one slot covers the entire configured CIDR block.  Replaces the
    per-class patricia tree allocation.
  - `ircd/s_newconf.c` — target-change tracking: `op_radixtree` (already
    present in libop) replaces the patricia tree; `op_patricia_node_t *pnode`
    removed from the `tgchange` and `ConfItem` structs.
- **Throttle hash table** (`ircd/reject.c`): connection-rate throttling
  now uses a 65 536-slot generational open-addressing hash table.  The
  entire table is zeroed on each generation roll (every
  `throttle_duration` seconds), eliminating individual entry expiry.
- **`op_patricia` removed from libop**: `patricia.c` removed from the
  shared library build; all related symbols removed from `export-syms.txt`.
  The `op_patricia.h` header is no longer included by `op_lib.h`.

#### oper authentication
- **SASL PLAIN oper authentication** (`modules/sasl_plain.c`): operators now
  authenticate via `AUTHENTICATE PLAIN` during connection registration.  The
  SASL payload carries `[authzid\0]authcid\0password`; authcid is the oper
  block name.  oper_up() fires automatically at 001 Welcome.
- **SASL EXTERNAL oper authentication** (`modules/sasl_external.c`):
  certificate-only oper blocks (`certfp_only = yes`) authenticate via
  `AUTHENTICATE EXTERNAL`.  Empty authzid (`=`) auto-discovers the matching
  block; a named authzid targets a specific block.
- **IRCX AUTH shorthand**: both mechanisms work via the existing IRCX `AUTH`
  command (`AUTH PLAIN I :<base64>` / `AUTH EXTERNAL I`) without requiring
  `CAP REQ :sasl`.
- **`certfp_only` operator flag**: new operator block flag that accepts a TLS
  certificate fingerprint as the sole credential.  No password required or
  checked.  Without `user =` lines any host is accepted (*@* added automatically).
- **`/OPER` stub**: the OPER command no longer authenticates.  Clients that
  send `/OPER` receive a notice directing them to SASL.  Server-to-server
  OPER propagation (`mc_oper`) is retained unchanged.
- **Shared auth module** (`ircd/auth_oper.c`, `include/auth_oper.h`):
  centralises all oper credential logic — `oper_check_password()`,
  `oper_check_certfp()`, `oper_find_by_name()`, `oper_find_certfp_only()`,
  `oper_find_certfp_match()`, `oper_log_success()`, `oper_log_failure()`.
  Failed attempts emit `L_FOPER` log entries and optional `SNO_GENERAL`
  notices (controlled by `failed_oper_notice` in `general{}`).
- **`pending_oper`** field on `LocalUser`: SASL mechanisms set this on success;
  `register_local_user()` calls `oper_up()` automatically at 001 Welcome.

#### user
- `oper_kick_protection`: IRC operators cannot be kicked or deopped by non-opers.
- `oper_auto_op`: IRC operators are automatically given chanop (+q) or higher on join.
  Configurable per-oper via `mode:auto_op` / `mode:auto_admin` privset privileges.
- God mode (`+G`) via `modules/m_ircx_oper_godmode.c`: full channel override for
  opers with the `mode:god` privilege.
- `rdns_lookups = yes|no`: reverse-DNS lookups can be disabled for fast deployments.
- SID auto-generation: if `sid` is omitted from `serverinfo{}`, a unique SID is
  derived deterministically from the server name via FNV-1a hash, logged at startup.
- Zero-config server linking via SVSSID collision negotiation.
- WebSocket transport support via `listen { wsock = yes; }`.
- **Dotless server names**: server names no longer require a dot/domain suffix;
  simple names like `ircxserver01` or `leaf02` are fully supported.
- **Built-in reserved names**: `system`, `server`, `services`, `global`,
  `localhost`, and `ircd` are permanently reserved and cannot be used as a
  server name or user nickname (bypasses ExemptResv).
- **Server-link nick force-rename**: when a dotless server name collides with an
  existing local user nickname, the user is automatically renamed (tries `nick_`,
  `nick__`, `nick___`, then `Guest<uid-tail>`) and sent an informative notice.
  Remote-user collisions still cause the link to be rejected.
- **Per-operation flood controls**: rate limiting for KICK, MODE, and PROP SET
  operations in addition to the existing packet-level flood controls.  The
  effective limit is the stricter of the server-global setting and an optional
  per-channel override set via PROP keys (`KICKFLOOD`, `MODEFLOOD`, `PROPFLOOD`
  in `N/T` format).  Clients with `mode:god` privilege or general opers with
  `no_oper_flood = yes` are exempt, consistent with `packet.c`.
- **Interactive configuration tool** (`tools/setup.py`): full setup and
  management wizard for `ircd.conf`; see README for details.

#### IRCX compliance (draft-pfenning-irc-extensions-04)
- **MODE ISIRCX pre-registration probe** (`m_mode.c`): unregistered clients may
  probe IRCX support via `MODE ISIRCX` or `MODE <nick> ISIRCX`; server responds
  with `800 RPL_IRCX`.  All other pre-registration MODE use still returns
  `451 ERR_NOTREGISTERED`.
- **CLONE notification** (`m_join.c`): when `check_cloneable()` creates a new
  numbered clone channel, the server broadcasts `CLONE #parent #clone` to all
  local members of the parent channel so clients can display the overflow channel.
- **Channel-context nick-list targeting** (`m_message.c`): supports IRCX-style
  `PRIVMSG #channel nick1 nick2 :text`; each nick must be a member of the channel
  (`441 ERR_USERNOTINCHANNEL` otherwise).
- **LAG per-channel fake-lag** (`m_message.c`): if a channel has the `LAG` PROP
  set (0–2 s), each successful channel message charges the sender's flood token
  bucket by `lag * client_flood_message_num`, giving real per-channel throttling.
- **New channel built-in PROP keys** (`m_ircx_prop_channel_builtins.c`):
  - `MEMBERLIMIT` — mirrors `+l` mode; writing sets/clears `+l` on the channel.
  - `PICS` — content-rating string (e.g. `"GA"`, `"PG"`, `"R"`); chanop write.
  - `LAG` — per-channel fake-lag value (integer 0–2); chanop write; range-validated.
  - `CLIENT` — arbitrary metadata; chanop-only read and write; hidden from non-ops.

#### IRCX channel modes (m_ircx_modes module)
- `+a` AUTHONLY — only services-authenticated users may join.
- `+d` CLONEABLE — channel creates numbered clones when full.
- `+f` NOFORMAT — raw text only; clients should not apply formatting.
- `+x` NOEXTERN — stricter no-external-messages than `+n`.
- `+P` PERMANENT — channel persists with no members (replaces charybdis +P semantics).

#### services runtime pause (2026)
- **`SVCPAUSE [GLOBAL]` / `SVCRESUME [GLOBAL]`** (`modules/m_accountoper.c`,
  `include/services.h`, `ircd/services_core.c`): new oper-only IRC commands
  that suspend and restore services enforcement at runtime without touching
  `ircd.conf` or requiring a REHASH.

  While paused the server behaves as if services are not running: channel AKICK
  and `+a` (AUTHONLY) access control are not enforced, auto-mode grants
  (`+o`/`+v` on join) are not applied, and MODELOCK is not re-applied.
  Account lookups, IDENTIFY, REGISTER, and all database writes continue to
  work normally — only the live enforcement hooks are suppressed.

  Without an argument the pause is local to this server only.  With `GLOBAL`
  the pause is propagated network-wide via the new `SVCSPAUSE on|off`
  server-to-server command (`[SERVER]` handler slot), which each receiving
  server forwards, ensuring every node is reached in one operation.

  The `services.paused` flag survives REHASH (runtime, not config) and must
  be explicitly cleared with `SVCRESUME`.  An `SNO_GENERAL L_NETWIDE` wallops
  is broadcast on both pause and resume so all opers are aware.

#### News bot daemon — newsd (2026)

`newsd` is a standalone async IRC client daemon that connects to Ophion as a
network service and delivers news headlines from 35+ RSS feeds to channels on
demand or on a configurable timer.

**Features:**

- 35+ RSS sources covering the full political spectrum (AP, Reuters, BBC, NPR,
  Fox, CNN, NYT, WaPo, WSJ, Bloomberg, Guardian, Al Jazeera, TechCrunch, Ars
  Technica, Wired, ESPN, Nature, ProPublica, The Intercept, Reason, and more)
- Topic filters: `world`, `us`, `politics`, `tech`, `science`, `business`,
  `finance`, `sports`, `health`, `environment`, `climate`, `entertainment`,
  `uk`, `europe`
- Political-leaning filters: `left`, `center-left`, `center`, `center-right`,
  `right`, `libertarian`, `liberal`, `conservative`, `neutral`
- Per-feed caching with configurable TTL (default 5 minutes)
- `feedparser` support with stdlib XML fallback when `feedparser` is not
  installed
- NickServ `IDENTIFY` and `OPER` authentication for service privileges
- Auto-rejoin after kick (service-like channel protection)
- Timer-based auto-posting to configured channels
- Exponential reconnect backoff (5 s → 300 s)

**Commands (channel or PM):**

| Command | Description |
|---------|-------------|
| `!news [topic] [leaning] [source]` | Fetch and display headlines |
| `!sources [topic\|leaning]` | List available source keys |
| `!newshelp` | Show usage in channel |
| `!newsjoin #channel` | Make bot join a channel (oper nicks only) |
| `!newsleave #channel` | Make bot leave a channel (oper nicks only) |

**Installation:**

```sh
meson setup build -Dnewsd=enabled && ninja -C build install
# optional: pip3 install feedparser
cp doc/newsd.conf.example /etc/ophion/newsd.conf
newsd /etc/ophion/newsd.conf
```

Configuration is JSON (see `doc/newsd.conf.example` for the full reference).
Build option: `-Dnewsd=auto` (default — installed when Python is available),
`-Dnewsd=enabled`, or `-Dnewsd=disabled`.

#### authd / auth
- **`disable_auth` bypass now honoured** (`ircd/authproc.c`): the
  `disable_auth = yes` general{} directive was previously parsed and stored
  but never acted upon — authd was still consulted for every connection
  regardless of the setting.  `authd_initiate_client()` now checks the flag
  before sending a `C` request to authd.  When set, the client is immediately
  marked as accepted (`auth.accepted = true`, `AUTHC_F_COMPLETE`) without any
  ident, rDNS, or DNSBL round-trip.  `auth.cid` is left at zero so the
  "waiting on authd" guard in `s_user.c` does not stall registration.  The
  `AUTHC_F_DEFERRED` flag is still honoured, so TLS connections continue to
  wait for the ssld handshake before reading data.

  This matters most for **PROXY protocol v2 listeners** (§24 stress tests):
  the PROXY header carries a spoofed client IP (e.g. `203.0.113.42`) that
  cannot be reached for ident or resolved via rDNS.  Before this fix the
  §24 tests would hang until authd's DNS timeout fired; they now complete
  in milliseconds.

#### Connection filtering — DNSBL expansion, iplist, DNS over TLS

##### DNSBL expanded directives

Four new directives are available in every `dnsbl {}` block:

| Directive | Type | Default | Description |
|-----------|------|---------|-------------|
| `action` | `reject` \| `warn` \| `kline` | `reject` | What to do on a hit. `warn` allows the client through but notifies opers. `kline` also adds a temporary K-line. |
| `duration` | time value | `1 hour` | K-line hold time; only meaningful with `action = kline`. |
| `log` | yes/no | `yes` | Whether to send an SNO_REJ oper notice on a hit. |
| `enabled` | yes/no | `yes` | Disable a zone without removing its block from the config. |

Example with all new fields:

```
dnsbl {
    host = "dnsbl.example.com";
    type = ipv4, ipv6;
    matches = "1", "2";
    reject_reason = "${nick}, your IP (${ip}) is in ${dnsbl-host}.";
    action = kline;
    duration = 6 hours;
    log = yes;
    enabled = yes;
};
```

##### iplist{} — downloadable CIDR blocklist

A new top-level config block downloads a plain-text CIDR/IP file at startup
and checks each connecting client against it **before** any DNSBL DNS queries
fire.  Matched IPs are handled without any DNS round-trip.

The download runs via a non-blocking fork+exec of `curl` (falling back to
`wget`).  The main event loop never blocks.  The list is parsed and loaded
into memory when the child exits, and re-downloaded at the configured refresh
interval.

```
iplist {
    url = "https://www.spamhaus.org/drop/drop.txt";   /* required */
    name = "Spamhaus DROP";                           /* optional label */
    reject_reason = "${nick}, your IP (${ip}) is on a local blocklist.";
    action = reject;        /* reject | warn | kline */
    duration = 1 hour;      /* K-line duration when action=kline */
    refresh = 86400;        /* re-download interval in seconds; 0=once */
    log = yes;
    enabled = yes;
};
```

Template variables in `reject_reason`: same as `dnsbl{}` plus `${list-name}`
(the value of the `name` directive).

##### DNS over TLS (DoT, RFC 7858)

All DNS queries (forward, rDNS, DNSBL) can now be encrypted over a TLS
connection to a configurable DoT resolver.  Requires wolfSSL (standard in
all Ophion builds).

```
general {
    secure_dns = yes;          /* enable DNS over TLS */
    dns_server = "1.1.1.1";   /* DoT server IP (default: 1.1.1.1 Cloudflare) */
    dns_port   = 853;          /* TCP port (default: 853, RFC 7858 standard) */
};
```

Well-known public DoT resolvers: `1.1.1.1` (Cloudflare), `9.9.9.9` (Quad9),
`8.8.8.8` (Google), `208.67.222.222` (OpenDNS).

#### DNSBL connection filtering

The DNSBL subsystem was rewritten in-process (`ircd/authproc.c`), replacing
the previous out-of-process authd daemon.  The config interface (`dnsbl{}` /
`blacklist{}` blocks) is unchanged.

**Architecture**

- DNSBL lookups run entirely within the ircd process — no authd subprocess.
- rDNS (reverse DNS hostname lookup) and all DNSBL zone queries for a
  connecting client run **concurrently** using the async DNS resolver.
  Registration proceeds as soon as both are complete (or cached).

**Caching**

| Cache | TTL | Max entries |
|---|---|---|
| DNSBL results (hit or miss) | 60 s | 4096 |
| rDNS results | 300 s | 4096 |

Results are cached per IP address, shared across all configured zones.
A positive (blocked) hit is cached so that a reconnecting banned IP is
rejected immediately from cache without re-querying the DNS.

**Configuration (`dnsbl {}` blocks)**

```
dnsbl {
    host = "zone.example.com";    /* DNSBL zone (required) */
    type = ipv4;                  /* ipv4 | ipv6 | ipv4, ipv6 (default: ipv4) */
    matches = "1", "2";           /* optional result-code filter (see below) */
    reject_reason = "...";        /* message shown to client; templates below */
};
```

Template variables in `reject_reason`:

| Variable | Value |
|---|---|
| `${ip}` | Connecting IP address |
| `${host}` | Resolved hostname (or IP if no rDNS) |
| `${dnsbl-host}` | DNSBL zone that produced the match |
| `${nick}` | Client's nick |
| `${network-name}` | `serverinfo::network_name` |

**`matches` field**

When omitted, any DNS A-record answer from the zone counts as a hit.
When specified, only listed return values match:

- Last-octet only: `"1"`, `"4"`, `"127"` — matches if the last octet equals this
- Full IPv4: `"127.0.0.1"` — matches only this exact return address

Most zones return `127.0.0.x` with different `x` values per abuse category.
Use `matches` to accept only the categories relevant to your network.

**Exemptions**

DNSBL checks are skipped for clients whose `auth{}` block carries:
- `dnsbl_exempt` — skip DNSBL only
- `kline_exempt` — implies `dnsbl_exempt`

Exempt clients receive a notice: `*** You are exempt from DNSBL listings`

**Operator notifications**

| Snotice mask | Trigger | Message |
|---|---|---|
| SNO_REJ (`+j`) | Client blocked by DNSBL | `Listed on DNSBL <zone>: <nick> (<user@host>) [<ip>] [<info>]` — network-wide |
| SNO_GENERAL (`+s`) | DNSBL returns malformed reply | `Garbage reply from DNSBL <zone>: <reply>` — throttled to once per hour per zone |

Exempt match notice (to client):
> `*** Your IP address <ip> is listed in <zone>, but you are exempt`

**Client notices during connection**

No notices are sent to the client while lookups are in progress — the
connection proceeds silently.

Blocked clients receive:
- ERR_YOUREBANNEDCREEP (465) with the parsed `reject_reason` message
- A reject-list entry (prevents immediate reconnect flooding)

**Statistics**

`/STATS d` — displays each configured DNSBL zone with its cumulative
hit count.  Hits are counted at client registration time.

**`blacklist {}` deprecation**

`blacklist {}` is a deprecated alias for `dnsbl {}`.  It accepts the same
directives but logs a warning on config load.  Migrate to `dnsbl {}`.

**OPM removed**

The OPM (open proxy monitor) subsystem has been removed.  Any `opm {}`
blocks in your config are silently ignored.  Use an external scanner such
as BOPM if open proxy detection is needed.

#### TLS certificate fingerprints (2026)

- **All certfp methods now carry a typed prefix** (`include/certfp.h`,
  `ircd/sslproc.c`): every fingerprint string stored on a client or compared
  against an `operator {}` / `connect {}` block now begins with a lowercase
  method tag that unambiguously identifies the hash algorithm:

  | `certfp_method` | Prefix written to `client->certfp` |
  |---|---|
  | `sha1` | `cert_sha1:` |
  | `sha256` | `cert_sha256:` |
  | `sha512` | `cert_sha512:` |
  | `spki_sha256` | `spki_sha256:` |
  | `spki_sha512` | `spki_sha512:` |

  Previously the `cert_sha*` methods emitted an empty prefix (bare hex), while
  the SPKI methods used RFC 7218 notation (`SPKI:SHA2-256:` / `SPKI:SHA2-512:`).
  This made it impossible to tell, from the fingerprint string alone, which
  algorithm produced it, and required operators to track the `certfp_method`
  setting separately.  The new uniform scheme matches what the test suite and
  documentation had always shown.

  **Migration**: update existing `fingerprint =` lines in `operator {}` and
  `connect {}` blocks by prepending the matching tag, e.g.:
  ```
  # old (cert_sha256, empty prefix)
  fingerprint = "deadbeefdeadbeef...";
  # new
  fingerprint = "cert_sha256:deadbeefdeadbeef...";
  ```
  Recompute with `bin/mkfingerprint <method> cert.pem` or the setup wizard.

- **Default `certfp_method` changed to `spki_sha512`** (`ircd/s_conf.c`):
  the compiled-in default was previously `cert_sha1` (legacy SHA-1 of the full
  DER certificate).  It is now `spki_sha512` — SHA-512 of the
  SubjectPublicKeyInfo, which provides the strongest collision resistance and
  survives certificate renewal as long as the private key is unchanged.
  If `certfp_method` is absent from `general {}` the server now behaves as if
  `certfp_method = spki_sha512;` is set.

- **`tools/setup.py` updated**: `get_cert_fingerprint()` now computes
  SPKI-SHA512 (was SHA-1).  The wizard prompts now show the `spki_sha512:`
  format and accept any prefixed string; the old `AA:BB:CC:` colon-separated
  SHA-1 format is auto-detected and mapped to `cert_sha1:<hex>`.

- **`certfp_in_whois` config option** (`general {}`, `modules/m_whois.c`):
  controls who may see the TLS certificate fingerprint line
  (`RPL_WHOISCERTFP 276`) in `/WHOIS` replies.

  | Value | Who sees the fingerprint |
  |---|---|
  | `all` | Everyone (default) |
  | `self` | The user themselves and IRC operators |
  | `opers` | IRC operators only |
  | `none` | Nobody — line is never sent |

  The fingerprint is always displayed with its method prefix
  (e.g. `spki_sha512:a1b2c3...`) so clients can identify the algorithm
  without checking `certfp_method`.

- **ssld now sends all five fingerprint hashes per TLS client**
  (`ssld/ssld.c`, `ircd/sslproc.c`, `include/client.h`):
  after every successful TLS handshake ssld computes and delivers a separate
  `'F'` message for every supported method
  (`cert_sha1`, `cert_sha256`, `cert_sha512`, `spki_sha256`, `spki_sha512`).
  The ircd stores them in `LocalUser::certfps[CERTFP_IDX_*]`.
  `client->certfp` continues to hold only the `certfp_method` hash for S2S
  propagation and remote-client code paths.

  Two new helper inlines in `include/certfp.h`:
  - `certfp_method_to_idx(int meth)` — maps an `OP_SSL_CERTFP_METH_*`
    constant to the `CERTFP_IDX_*` array index
  - `certfp_prefix_to_idx(const char *fp)` — detects the method from a
    stored fingerprint's prefix (e.g. `"spki_sha512:"`)

- **`certfp_whois_method` config option** (`general {}`, `modules/m_whois.c`):
  controls which fingerprint hash algorithm is shown in `/WHOIS`
  (`RPL_WHOISCERTFP 276`).  Independent of `certfp_method` (used for auth).

  Accepted values: `sha1`, `sha256`, `sha512`, `spki_sha256`, `spki_sha512`.
  Default: `spki_sha512`.

  Example — authenticate with SPKI-SHA512 but show the shorter SPKI-SHA256
  hash to users in `/WHOIS`:
  ```
  general {
      certfp_method        = spki_sha512;  /* used for NickServ/oper auth */
      certfp_whois_method  = spki_sha256;  /* shown in /WHOIS             */
  };
  ```

  For users connected via server links only `client->certfp` is available;
  `certfp_whois_method` is honoured only for locally-connected clients.

- **oper block fingerprints now support any hash method**
  (`ircd/auth_oper.c`, `ircd/newconf.c`):
  `oper_check_certfp()` detects the method from the prefix of the configured
  fingerprint string and compares it against the appropriate stored hash from
  `localClient->certfps[]`.

  This means an oper block can use any of the five hash methods regardless of
  `general::certfp_method`.  Different opers can authenticate with different
  fingerprint types simultaneously:

  ```
  oper "alice" {
      fingerprint = "spki_sha512:a1b2c3...";  /* SPKI-SHA512 */
  };
  oper "bob" {
      fingerprint = "spki_sha256:d4e5f6...";  /* SPKI-SHA256 */
  };
  oper "legacy" {
      fingerprint = "cert_sha1:deadbeef...";  /* SHA-1 cert  */
  };
  ```

  For remote clients (authenticated via server links) only `client->certfp`
  (the `certfp_method` hash) is available; if the configured fingerprint's
  method differs from `certfp_method` authentication will fail for remote
  clients.

#### conf
- **`listen {}` directive order is now irrelevant** (`ircd/newconf.c`): per-block
  options such as `proxy = yes`, `ssl_cert`, `ssl_key`, and `sni_name` are now
  applied after all directives in the `listen {}` block have been parsed, rather
  than at the moment each `port =` or `sslport =` line is processed.  This means
  `proxy = yes` (and similar flags) works correctly whether it appears before or
  after the `port =` directive in the block.  Previously, placing `port =` before
  `proxy = yes` silently produced a non-proxy listener, causing PROXY v2
  connections to be mishandled (the PROXY header was consumed as IRC data and the
  embedded `QUIT` bytes in the 12-byte v2 signature caused an immediate disconnect).
- `client_flood_burst_max`, `client_flood_burst_rate`, `client_flood_message_time`,
  `client_flood_message_num`: fine-grained flood control knobs.
- `post_registration_delay`: delay before processing commands from newly registered users.
- `dnsbl {}` block name (replaces old `blacklist {}` block name).
- `certfp_method = spki_sha256` (or spki_sha512): SPKI-based certificate fingerprints
  that survive certificate renewal.
- `kick_flood_count`, `kick_flood_time`: per-user KICK flood limit (0 = disabled).
- `mode_flood_count`, `mode_flood_time`: per-user MODE flood limit (0 = disabled).
- `prop_flood_count`, `prop_flood_time`: per-user PROP SET flood limit (0 = disabled).
- `max_mode_params`: maximum number of MODE parameters accepted per command (default 4).
- `mode_broadcast_params`: maximum MODE params included when broadcasting to servers.

#### Oper privilege consolidation and `umode +H` hide-oper (2026)

The oper privilege system has been significantly condensed from ~25 discrete
strings down to a smaller, clearly-named set.  Backward-compatible macro aliases
are preserved throughout the C source so existing modules compile without changes.

**Renamed/merged privileges:**

| Old string(s) | New string | Notes |
|---|---|---|
| `oper:unkline`, `oper:kline`, `oper:xline`, `oper:resv` | `oper:ban` | All local ban management under one token |
| `oper:global_kline`, `oper:global_xline`, `oper:global_resv` | `oper:ban_global` | Remote ban management |
| `oper:kill`, `oper:local_kill` | `oper:kill` / `oper:kill_global` | Kill local vs network-wide |
| `oper:die`, `oper:rehash` | `oper:server` | Server-management commands |
| `oper:remoteban` | merged into `oper:ban_global` | |
| `oper:general` | merged into `oper:info` | Stats access no longer a separate privilege |
| `oper:operwall`, `oper:mass_notice` | `oper:notice` | All broadcast messaging under one token |
| `oper:grant` | merged into `oper:admin` | Granting oper status is an admin operation |
| `auspex:oper`, `auspex:info`, `auspex:umodes`, `auspex:hostname`, `auspex:cmodes`, `auspex:whois` | `auspex` | All visibility in one privilege |
| `mode:operpeace` | merged into `mode:god` | +M immunity is a god-tier ability |
| `mode:admin` | removed | `oper:admin` always sets `umode +a` automatically |
| `mode:hidden` | removed | Replaced by runtime `umode +H` (see below) |

**`umode +H` — hide oper/admin status**

Any IRC operator may now set `umode +H` to hide their oper and admin status
from users who do not have `auspex`:

- Hidden opers do not appear in `/stats p` for non-auspex users.
- `/WHOIS` does not show the operator or admin line to non-auspex users.
- Both `+o` (oper) and `+a` (admin) badges are concealed simultaneously.
- `+H` is cleared automatically when the oper de-opers (`-o`).
- Opers with `auspex` always see through `+H`.

Setting `+H` does not require a privilege flag — it is a self-applicable mode
available to all opers.  Hiding admin status only (leaving oper visible) is
also possible by removing `+a` independently:

```
/mode nick +H     hide both oper and admin status
/mode nick -H     reveal status again
/mode nick -a     show as regular oper, hide admin badge only
```

The `mode:hidden` privilege flag and the old `IsOperInvis`/`IsOperHiddenAdmin`
macros have been removed.  The `no_oper_invis` extension now checks `IsHideOper`
(`umode +H`) rather than the removed flag.

**Note on `helpops`:** The helpops extension (`extensions/helpops.c`) used
`umode +H` previously (via `find_umode_slot()`).  It has been moved to
`umode +h` (lowercase) to avoid conflict with the new static `+H` assignment.

#### filter.c 0.6 — PCRE2 rewrite, pattern IDs, LIST/STATUS/REMOVE (2026)

The `extensions/filter.so` spam filter has been fully rewritten:

**Backend: Hyperscan → PCRE2**

The previous version required patterns to be compiled offline with the
Hyperscan toolchain and uploaded as base64-encoded binary blobs.  The new
version uses [PCRE2](https://github.com/PCRE2Project/pcre2) compiled directly
on the server at `SETFILTER … APPLY` time.  No external tooling, no binary
blobs, no special build environment required.

Patterns support the full PCRE2 regex syntax and are compiled with
`PCRE2_CASELESS | PCRE2_UTF | PCRE2_UCP` plus JIT compilation on platforms
that support it.

**New SETFILTER sub-commands**

Two new management sub-commands have been added alongside the existing
`NEW`/`ADD`/`APPLY`/`ABORT`/`DROP`/`ENABLE`/`DISABLE`:

| Sub-command | Description |
|---|---|
| `SETFILTER <token> LIST` | List all active patterns with their IDs, flags, and regex strings |
| `SETFILTER <token> STATUS` | Show enabled/disabled state, active pattern count, and fill-cycle state |
| `SETFILTER <token> REMOVE <id>` | Remove one active pattern by ID without a full reload cycle |

**Pattern IDs**

Every pattern is now assigned a sequential integer ID at `ADD` time.  IDs are
monotonically increasing and never reused within a session.  `REMOVE <id>`
uses these IDs; `LIST` displays them.

**Improved alarm messages**

`alarm` action notices now include the matching pattern's ID:

```
FILTER#<id>: nick!user@host [ip] CMD [target]
```

**Server-split safety**

An in-progress `NEW`…`ADD` fill cycle is automatically aborted when a server
splits.  An SNO_GENERAL notice is sent to opers: `"FILTER: pending fill aborted
due to server split."`.

**Module version:** 0.4 (Hyperscan) → 0.5 (PCRE2 initial) → 0.6 (current)

#### code

- `make_conf(void)`, `temp_conf_bucket()` helper in `ircd/s_conf.c`.
- Removed all static-local buffers in `modules/core/m_join.c`.
- `set_final_mode` uses `SETDIR` macro; `remove_our_modes` uses `mode_strip_table`.
- `parse_sjoin_modes` bounds check ordering fixed.
- `is_builtin_resv()` in `ircd/s_newconf.c`: permanent name reservation that
  cannot be bypassed by ExemptResv.
- `server_link_nick_fnc()` in `ircd/client.c`: force-renames a local user whose
  nickname conflicts with a linking dotless server name.
- `ircd/flood.c`: new `flood_exempt()` helper ensures all operation flood checks
  honour the same oper-bypass rules as `packet.c`.
- Server hash-table updated on REHASH rename: `del_from_client_hash` +
  `add_to_client_hash` ensure the server is findable under its new name.
- **`snprintf` safety pass** (`ircd/match.c`, `ircd/chmode.c`, `ircd/s_user.c`):
  every remaining bare `sprintf` call replaced with `snprintf` carrying an
  explicit buffer-size argument, eliminating all potential write-past-end
  overflows in those files.  The IPv4-from-IPv6 `ntop` call in
  `matchset_for_client` additionally gains a `(size_t)n` guard so a truncated
  prefix cannot produce a negative remainder passed to `op_inet_ntop_sock`.
- **C99 modernisation** (`ircd/match.c`, `ircd/chmode.c`, `ircd/s_user.c`):
  multi-variable declarations split to one-per-line; loop counters declared at
  point of use with `for (int i = …)`; pointer zero-initialisers changed from
  `= 0` to `= NULL`; empty for-loop bodies standardised to a bare `;` on its
  own indented line; scattered declare-then-assign patterns merged into
  declare-with-initialiser.  The build now enforces `gnu11` via
  `default_options : ['c_std=gnu11']` in `meson.build`.

---

## charybdis-4.1.2

### user
- src/s_user.c: don't corrupt usermodes on module unload/reload

## charybdis-4.1.1

### security
- Fix an issue with the PASS command and duplicate server instances.

### misc
- Fix connection hang with blacklist/opm when ident is disabled.
- Improve SASL CAP notification when the services server disconnects.
- MbedTLS: Support ChaCha20-Poly1305 in default cipher suites.

## charybdis-4.1

### misc
- SCTP is now supported for server connections (and optionally, user connections)

## charybdis-4.0.1

### server protocol
- SJOIN messages were being constructed in a 1024 byte buffer and truncated to 512 bytes
  when sending. This caused channels with more than 50 users to fail to propagate all of
  them during a net join.

## charybdis-4.0

### build
- Build system has been converted to libtool + automake for sanity reasons.
- The compile date is now set at configure time rather than build time, allowing for
  reproducible builds. (#148, #149)


### user
- Import the ability to exceed MAXCHANNELS from ircd-seven.
- Implement IRCv3.2 enhanced capability negotiation (`CAP LS 302`).
- Implement support for receiving and sending IRCv3 message tags.
- Implement IRCv3.2 capabilities: (#141)
  - account-tag
  - echo-message
  - invite-notify
  - sasl
  - server-time
- SASL: certificate fingerprints are now always sent to the SASL agent, allowing for
  the certificate to be used as a second authentication factor.

### oper
- Merge several features from ircd-seven:
  - Implement support for remote DIE/RESTART.
  - Implement support for remote MODLOAD et al commands.
  - Add the GRANT command which allows for temporarily opering a client.
  - Implement the hidden oper-only channel modes framework.
  - Implement a channel mode that disallows kicking IRC operators (+M).
- Enhance the oper override system, allowing more flexibility and detail
  in network-wide notices.
- DNS, ident, and blacklist lookups have been moved to a dedicated daemon known
  as authd. Some cosmetic changes to blacklist statistics and rejection notices
  have resulted.
- An experimental OPM scanner has been added to authd. Plaintext SOCKS4,
  SOCKS5, and HTTP CONNECT proxies can be checked for.
- The LOCOPS command has been moved from core to an extension.
- All core modules in charybdis have descriptions, which are shown in MODLIST.
- Suffixes should not be used when doing /MODLOAD, /MODUNLOAD, /MODRELOAD, etc.

### misc
- Support for WebSocket has been added, use the listen::wsock option to switch
  a listener into websocket mode.

### conf
- Add the ability to strip color codes from topics unconditionally.
- The obsolete hub option from server info has been removed.

### docs
- The documentation has been cleaned up; obsolete files have been purged, and
  files have been renamed and shuffled around to be more consistent.

### code
- `common.h` is gone. Everything useful in it was moved to `ircd_defs.h`.
- `config.h` is gone; the few remaining knobs in it were not for configuration
  by mere mortals, and mostly existed as a 2.8 relic. Most of the knobs live in
  `defaults.h`, but one is well-advised to stay away unless they know exactly
  what they are doing.
- A new module API has been introduced, known as AV2. It includes things such as
  module datecodes (to ensure modules don't fall out of sync with the code),
  module descriptions, and other fun things.
- Alias and module commands are now in m_alias and m_modules, respectively, and
  can be reloaded if need be. For sanity reasons, m_modules is a core module,
  and cannot be unloaded.
- irc_dictionary and irc_radixtree related functions are now in librb, and
  prefixed accordingly. Typedefs have been added for consistency with existing
  data structures. For example, now you would write `rb_dictionary *foo` and
  `RB_DICTIONARY_FOREACH`.
- C99 bools are now included and used in the code. Don't use ints as simple true
  or false flags anymore. In accordance with this change, the `YES`/`NO` and
  `TRUE`/`FALSE` macros have been removed.
- Return types from command handlers have been axed, as they have been useless
  for years.
- libratbox has been renamed to librb, as we have diverged from upstream long
  ago.
- Almost all 2.8-style hashtable structures have been moved to dictionaries or
  radix trees, resulting in significant memory savings.
- The block allocator has been disabled and is no longer used.
- The ratbox client capabilities have been ported to use the ircd capabilities
  framework, allowing for modules to provide capabilities.
- Support for restarting ssld has been added.  ssld processes which are still
  servicing clients will remain in use, but not service new connections, and
  are garbage collected when they are no longer servicing connections.
- Support for ratbox-style 'iodebug' hooks has been removed.
- New channel types may be added by modules, see `extensions/chantype_dummy.c`
  for a very simple example.

## charybdis-3.5.0

### server protocol
- Fix propagation of ip_cloaking hostname changes (only when setting or
  unsetting the umode after connection).
- Fix a remote-triggerable crash triggered by the CAPAB parsing code.
- As per the TS6 spec, require QS and ENCAP capabilities.
- Require EX and IE capabilities (+e and +I cmodes).
- Check that UIDs start with the server's SID.

### user
- Allow mode queries on mlocked modes. In particular, allow /mode #channel f
  to query the forward channel even if +f is mlocked.
- Strip colours from channel topics in /list.
- If umode +D or +g are oper-only, don't advertise them in 005.
- If MONITOR is not enabled, don't advertise it in 005.
- Add starttls as per ircv3.
- Abort a whowas listing when it would exceed SendQ, which would previously
  disconnect the user.
- Reject nicks with '~' in them, rather than truncating at the '~'.
- Remove CHARSET=ascii from ISUPPORT
- Use the normal rules for IP visibility in /whowas.
- Cmode +c now strips '\x0F' (^O, formatting off), fixing weird rendering in
  some clients that internally use mIRC formatting such as highlighted
  messages in HexChat.
- Indicate join failure because of the chm_sslonly extension (cmode +S) using
  the same 480 numeric as ircd-ratbox.
- Do not allow SASL authentication when the configured SASL agent is unavailable.
- Automatically add unidentified users to the ACCEPT list when a user is set +R,
  as we do when the user is set +g.
- Implement IRCv3.2 capabilities:
  - cap-notify
  - chghost
  - userhost-in-names
- Implement the $&, $| and $m extban types:
  - $& combines 1 or more child extbans as an AND expression
  - $| combines 1 or more child extbans as an OR expression
  - $m provides normal hostmask matching as an extban for the above
- Do not allow STARTTLS if a connection is already using TLS.
- Display an operator's privilege set in WHOIS.
- The $o extban now matches against privilege set names as well as individual
  privileges.  Privilege set names are preferred over individual privileges.

### oper
- Fix a crash with /testline.
- Complain to opers if a server that isn't a service tries to
  SU/RSFNC/NICKDELAY/SVSLOGIN.
- Turn off umode +p (override) when deopering.
- Make listener error messages (e.g. port already in use) visible by default
  instead of only on snomask +d and in ioerrorlog.
- Remove snotes on +r about GET/PUT/POST commands ("HTTP Proxy disconnected").
- Add DNSBL snotes on snomask +r.

### config
- Add hide_uncommon_channels extension to hide uncommon channel memberships in WHOIS,
  like in ircd-seven.
- Add chm_nonotice extension, cmode +T to reject notices.
- Add restrict-unauthenticated extension, prevents unauthenticated users from
  doing anything as channel operator.
- Add no_kill_services extension, prevents local opers from killing services.
- Allow matching specific replies of DNSBLs, using the new matches option.
- Remove blowfish crypt since it has the BSD advertising clause.
- Fix SHA256 ($5$) crypt.
- Make the channel::channel_target_change option actually work (it used to be
  always on).
- SSL/TLS listeners now have defer_accept unconditionally enabled on them.
- The method used for certificate fingerprints (CertFP) is now configurable.
  SHA1, SHA256 and SHA512 are available options.
- The minimum user threshold for channels in default /list output is now
  configurable.

### misc
- Work around timerfd/signalfd brokenness on OpenVZ.
- Fix a compilation issue in libratbox/src/sigio.c with recent glibc.
- Extend documentation slightly.
- Remove a BSD advertising clause that permission was granted to remove.
- Add support for hooking PRIVMSG/NOTICE.
- Add wolfSSL backend for SSL/TLS.
- Remove EGD support.
- Try other DNS servers if errors or corrupt replies are encountered.
- Rename genssl.sh script to genssl.
- Choose more secure SSL/TLS algorithms.
- Fix reconnecting with SSL/TLS with some clients such as ChatZilla (see
  https://bugzilla.mozilla.org/show_bug.cgi?id=858394#c34 for details.)
- Improve error messages about the configuration file.
- Fix a crash when compiled with recent clang on 32-bit systems.
- Fix various memory leaks in rehash.
- Fix various code quality issues.
- Add --with-shared-sqlite to allow distribution packages to link to a shared
  sqlite library. Using this is not recommended for on-server compilation.
- ISUPPORT tokens which are actually provided by modules have been moved to their
  respective modules.

## charybdis-3.4.0

### server protocol
- Allow overriding opers (with the new extension) to op themselves on channels.
- Allow RSFNC to change a nickname's capitalization only.
- Add channel ban forwarding <mask>$<channel> much like ircd-seven. Local use
  of this is controlled by the channel::use_forward config option.
- Add ENCAP TGINFO to propagate IP addresses that exceeded target change
  limits (these get a lower limit when they reconnect).

### user
- Consider bogus CTCP ACTION messages (without action text) CTCP (for
  cmode +C).
- Send ERR_TOOMANYCHANNELS for each channel join that fails due to channel
  limits.
- Add account-notify client capability to notify clients about logins and
  logouts of users in common channels. See doc/account-notify.txt.
- Add extended-join client capability to add account name and ircname to JOIN.
- Add topic TS and channel TS constraints for /LIST (T<, T>, C<, C>
  parameters as in some other servers).
- Disallow wildcarded nicknames in "hunted" parameters like /stats and /motd.
- Disallow mIRC italics in channel names when disable_fake_channels.
- Add AUTHENTICATE EXTERNAL support, allows SASL authentication using a
  certificate fingerprint.
- Allow channel::kick_on_split_riding to protect channels with mlocked keys.
- The NICKLEN token in 005 now only specifies the maximum usable nick length.
  The MAXNICKLEN token specifies the maximum nick length any user can have.
- Disallow $ in usernames as this may cause problems with ban forwarding.
- Add an error message (numeric 743) if a ban mask is invalid.
- Extract the underlying IPv4 address from 6to4 and Teredo IPv6 addresses.
  Show it in a remote /whois and check channel bans, quiets, D:lines and
  K:lines against it. Note that ban exceptions and auth{} blocks are not
  checked.
- Allow normal users to perform /privs on themselves, showing some privileges
  from the auth{} block.
- Add away-notify client capability, see doc/away-notify.txt.
- Add rate limit for high-bandwidth commands, in particular /who <channel>.
- Rate limit /away to help avoid flooding via away-notify.
- Apply colour stripping (cmode +c) and CTCP checking (cmode +C) to messages
  to @/+ channel as well.
- Channel mode +c (and other places that disallow colour codes) now also strip
  ASCII 4 (a different kind of colour code).

### oper
- Add operspy for /list.
- Add a server notice to snomask +b if a user exceeds target change limits.
- Add missing server notice for kills from RSFNC and SVSLOGIN.
- Add /stats C to show information about dynamically loaded server
  capabilities.

### config
- Add support for linking using SSL certificate fingerprints as the link
  credential rather than the traditional password pair.
- Add m_roleplay extension, provides various roleplay commands.
- Add override extension, umode +p oper override for opers with mode:override
  permission, with accountability notices and timeout. Note that opers cannot
  op themselves if there are older servers on the network.
- Add channel::disable_local_channels config option.
- Add support for IPv6 DNSBLs. A new "type" option specifies the IP version(s)
  for which each DNSBL should be checked.
- Make flood control settings configurable by those who know exactly what they
  are doing.
- Add serverinfo::nicklen config option to limit the nick length for local
  users. Different values of this option do not break the server protocol.
- Add extb_usermode extension, $m:+-<modes> extban matching against umodes.
- Extend extb_oper extension to allow matching against oper privileges.
- Add m_remove extension, /remove command as in ircd-seven.
- Add general::away_interval to allow configuring /away rate limiting.
- Add listener::defer_accept to delay accepting a connection until the client
  sends data. This depends on kernel support. It may break BOPM checking.

### misc
- In mkpasswd, default to SHA512-based crypt instead of MD5-based crypt.
- Add --with-custom-branding and --with-custom-version configure options to
  help forks/patchsets distinguish themselves.
- Change version control from Mercurial to GIT.
- Ensure SIGHUP and SIGINT keep working after a SIGINT restart.
- Add --enable-fhs-paths configure option to allow installing into a more
  FHS-like hierarchy.

## charybdis-3.3.0

### server protocol
- Add new BAN command, for propagated network-wide bans (K/X:lines and RESVs).
  These will burst to new servers as they are introduced, and will stay in sync
  across the whole network (new BAN capab).
- Add new MLOCK command, to implement ircd-side channel mode locks. This allows
  services to send out a list of mode letters for a given channel which may not
  be changed, preventing mode fights between services and client bots (new MLOCK
  capab).

### user
- New RPL_QUIETLIST(728) and RPL_ENDOFQUIETLIST(729) numerics are used for the
  quiet (+q) list, instead of overloading the ban list numerics.
- Users may no longer change the topic of a -t channel if they cannot send to
  it.
- Add help for EXTBAN, describing the syntax of extended bans in general, as
  well as the most common types.
- Changed AWAY messages are now propagated to other servers. Previously, AWAY
  was only propagated when the user was not already away.
- Channel mode +c (and other places that disallow colour codes) now also strip
  ASCII 29 (mIRC 7 italics).
- Add auto-accept for user mode +g (callerid): Messaging a user while set +g
  will automatically add them to your accept list.
- Add target change for channels.  It applies to unopped, unvoiced and unopered
  users.  This has the effect of stopping spambots which join, message and part
  many channels at a time.
- Show RPL_WHOISLOGGEDIN in /whowas as well as in /whois entries.  This adds at
  most an additional 0.5MB of memory usage.
### config
- Add general::use_propagated_bans to switch the new BAN system on or off.
- Add general::default_ident_timeout, to control the timeout for identd (auth)
  connections.
- Add channel::channel_target_change to switch the new channel target change limits
  on or off.
- Fix class::number_per_ident so that it also applies to connections without
  identd.
- Change the example sslport option to 6697, which is more standard than 9999.
### misc
- The custom channel mode API has been rewritten, allowing these modules to work
  correctly when reloaded, or loaded from the config file.
- The EFNet RBL is now recommended, instead of DroneBL.
- Remove the unsupported modules directory.
- Numerous bug fixes and code cleanups.
- In mkpasswd, default to MD5 crypt instead of insecure DES.

## charybdis-3.2.0

### server protocol
- Apply +z to messages blocked by +b and +q as well. (new EOPMOD capab)
- Add new topic command ETB, allowing services to set topic+setter+ts always.
  (new EOPMOD capab)
- The slash ('/') character is now allowed in spoofs.

### user
- Add can_kick hook, based on the ircd-seven one.
- Add cmode +C (no CTCP) from ircd-seven.
- Flood checking has been reworked.
- Fix op-moderate (cmode +z) for channel names with '@'.
- Add CERTFP support, allowing users to connect with an SSL client
  certificate and propagating the certificate fingerprint to other servers.
  Services packages can use this to identify users based on client
  certificates.
- Maintain the list of recently used targets (for the target change
  anti-spam system) in most-recently-used order, overwriting the least
  recently used target with a new one. This should be friendlier to users
  without giving spambots anything.
- Do not require target change slots for replying to the last five users to
  send a private message, notice or invite.
- Apply target change restrictions to /invite.
- Apply umode +g/+R restrictions to /invite, with the difference that
  instead of sending "<user> is messaging you" the invite is let through
  since that is just as noisy.

### oper
- Add /rehash throttles to clear throttling.
- Send all server notices resulting from a remote /rehash to the oper.
- '\s' for space is now part of the matching, not a substitution at xline
  time, fixing various issues with it.
- Display o:line "nickname" in oper-up server notices.
- Fix sendq exceeded snotes for servers.
- SCAN UMODES: default list-max to 500, like a global WHO.
- Ignore directory names in MODRELOAD to avoid crashing if it is a core
  module and the path is incorrect.
- Tweaks to spambot checks.

### config
- Add channel::only_ascii_channels config option to restrict channel names
  to printable ascii only.
- Add channel::resv_forcepart, forcibly parts local users on channel RESV,
  default enabled.

### misc
- New mkpasswd from ircd-ratbox.
- Check more system calls for errors and handle the errors.
- Various ssld/libratbox bugfixes from ircd-ratbox. [some MERGED]
- Fix fd passing on FreeBSD/amd64 and possibly Solaris/sparc. [MERGED]
- Various documentation improvements. [some MERGED]
- Fix some crash issues. [MERGED]
- Add bandb from ircd-ratbox, which stores permanent dlines/klines/xlines/resvs
  in an sqlite database instead of a flatfile and does the storage in a
  helper process. Use bin/bantool -i to import your old bans into the
  database.

## charybdis-3.1.0

- Remove TS5 support. No TS5 servers are permitted in a network with
  charybdis 3.1.0 or newer, except jupes.
- Replace oper flags by privilege sets (privsets). This adds an extra
  level of indirection between oper flags and operator blocks. /stats O
  (capital O) shows the configured privsets.
- Update libratbox and ssld from upstream and use it better.
- Add auth_user to auth{}. This allows specifying a username:password instead
  of just a password in PASS, so that a fixed user@host is not necessary
  for a specific auth{} block.
- Add need_ssl to auth{} and operator{}. This makes these blocks reject
  the user if not connected via SSL.
- Allow modules to provide simple channel modes without parameter.
- Remove restrictions on CNAME in the resolver.
- Make the resolver remember nonresponsive nameservers.
- Move nick collision notices from +s to +k.
- Add additional information to various server notices about server
  connections.
- Show throttle information in /stats t.
- Show rejectcache and throttle information in /testline.
- Show oper reason in /testline.
- Allow opers to see other users' umodes with /mode <nick>.
- SCAN UMODES GLOBAL NO-LIST MASK <mask> is no longer an operspy command.
- Also apply floodcount to messages to remote clients (except services).
- Remove user@server messages to local users. Sending such messages to
  remote servers is still possible, for securely messaging pseudoservers
  whether service{}'ed or not. The special oper-only syntax opers@server
  remains as well.
- Allow /list on a named +p channel. A full /list already included +p channels.
- Add operspy /topic.
- For remote rehashes, send error messages to the requesting oper as well.
- Disable autoconnect for a server with excessive TS delta.
- Disallow invites to juped channels.
- Warn about certain duplicate and redundant auth blocks.
- Make PRIVMSG/NOTICE behave as CPRIVMSG/CNOTICE automatically if possible.
- Allow +z messages from outside if a channel is -n.
- Allow coloured part reasons in -c channels.
- Add ircu-like WHOX support. This allows requesting specific information
  in /who and allows obtaining services login name for all users in a
  channel. XChat/Conspire use WHOX to update away status more efficiently.
- Allow opers and shide_exempt users to see hopcounts even if flatten_links
  is on.
- Rework ip_cloaking.
- Add the IP address to userlog, as in ircd-ratbox 3.0.
- Split cidr_bitlen into cidr_ipv4_bitlen and cidr_ipv6_bitlen.
- Allow using ziplinks with SSL connections.
- Fix an off by one error with zipstats processing, which could overwrite
  a variable with NULL causing a crash on some systems.
- Document some extensions in charybdis-oper-guide.
- Add more server protocol documentation.
- Add m_sendbans extension, SENDBANS command to propagate xlines and resvs
  manually.
- Add chm_sslonly extension, cmode +S for SSL/TLS only channels.
- Add chm_operonly extension, cmode +O for IRCop only channels.
- Add chm_adminonly extension, cmode +A for server admin only channels.
- Various code cleanups.

## charybdis-3.0.4

- Fix a crash on certain recent versions of Ubuntu.
- Allow 127.x.y.z for DNSBL replies instead of just 127.0.0.x.
- Various documentation improvements.

## charybdis-3.0.3

- Fix IPv6 D:lines
- Fix rejectcache and unknown_count.
- Fix genssl.sh.
- Fix ident for SSL/TLS connections.
- Fix SSL/TLS bugs for servers with more than about 100 connections.
- Small bugfixes.

## charybdis-3.0.2

- Improve OLIST extension error messages.
- Improve some kline error checking.
- Avoid timing out clients if we are still waiting for a DNSBL lookup.
- Fix resolver hangs with epoll.
- Fix compilation without zlib.

## charybdis-3.0.1

- Fix occasional hung clients with kqueue.
- Fix a rare ssld crash.
- Fix a bug that could cause incorrect connect failure reasons to be
  reported.
- Make the IRCd work on MacOS X again.

## charybdis-3.0.0

- Port the IRCd to libratbox, which has improved our portability and allows
  us to reuse low-level code instead of maintaining our own.
- Change configuration of maximum number of clients to ircd-ratbox 3 way.
- Add adminwall from ircd-ratbox, as an extension.
- Add client and server-to-server SSL, read example.conf for setup.
- Replace servlink with ssld (also for ziplinks).
- A new extban, $z, has been added for ssl users (extensions/extb_ssl.so).
- A new compatibility channel mode, +R, has been added, it sets
  +q/-q $~a (extensions/chm_operonly_compat.so). This is similar to
  the +R seen in ircd-seven.
- A new compatibility channel mode, +S, has been added, it sets
  +b/-b $~z (extensions/chm_sslonly_compat.so).
- A new compatibility channel mode, +O, has been added, it sets
  +iI/-iI $o (extensions/chm_operonly_compat.so).
- Add remote D:lines. Note that these are not enabled by default.
- Remove EFnet-style G:lines. Noone appears to use these.
- Remove idle time checking (auto disconnecting users idle too long).
- Display a notice to clients when the IRCd is shut down using SIGTERM.
- Some error messages have been clarified to enhance usability.
- Close the link to servers that send invalid nicks (e.g. nicklen mismatches).
  Formerly the users were killed from the network.
- Enable topicburst by default in connect{}.
- Fix a potential desync which can happen with oper override.
- Remove "deopped" flag (TS5 legacy).
- Use 127.0.0.1 as nameserver if none can be found in /etc/resolv.conf.
- Only accept 127.0.0.x as a dnsbl listing.
- Change cloaking module (same as 2.2.1, different from 2.2.0).
- Make some more server notices about failed remote connect attempts
  network wide.
- Make some server notices about flooders and TS delta network wide.
- Remove redundant "<server> had been connected for <time>" server notice.
- Add resv oper privilege to control /resv, /unresv and cmode +L and +P,
  enabled by default.
- Add mass_notice oper privilege to control global notices and /wallops,
  enabled by default.
- Rework unkline/undline/unxline/unresv so they show the exact item removed
  and do not rehash bans.
- Show opers a list of recently (<24hrs) split servers in /map.
- Add /privs command, shows effective privileges of a client.

## charybdis-2.2.0

- The I/O code has been reworked, file descriptor metadata is stored in a
  hashtable and the maximum number of clients can now be set in ircd.conf.
- Improve error checking and error messages for kline/dline/xline/resv files.
- Allow kline ipv6:address, unkline some.host and unkline ipv6:address
  without *@.
- Add accountability (wallops, log) to OKICK extension.
- Add opernick to OPME/OMODE/OJOIN log messages.
- Add use_forward option, allows disabling cmode +fFQ and umode +Q.
- Add keyword substitution to DNSBL reasons, making it possible to show
  things like the user's IP address in the reason.
- Use sendto_one_notice() more.
- Server notices about kills now include the victim's nick!user@host instead
  of just nick.
- Include real hostname in Closing Link message for unknown connections
  that have sent USER, in particular banned users.
- Add some documentation about the SASL client protocol.
- Change spambot, flooder and jupe joiner notices from host to orighost.
- Remove the last remains of server hostmasking (this made it possible to
  have multiple servers with similar names appear as a single server).
- Keep bitmasks of modularized umodes reserved forever to the letter,
  avoiding problems when reloading umode modules in a different order.
- Fix -logfile.
- Update to the new revision (v8) of the TS6 spec, this fixes problems with
  joins reversing certain mode changes crossing them. This interoperates
  with older versions.
- Put "End of Channel Quiet List" at the end of +q lists.
- Fix invisible count getting desynched from reality if the act of opering
  up sets -i or +i.
- Don't leak auth{} spoofed IP addresses in +f notices.
- Shorten quit/part/kick reasons to avoid quit reasons overflowing the
  client exiting server notice (from TOPICLEN to 260).
- Fix some cases where 10 char usernames lose their final character.
- Move username check after xline and dnsbl checks, so it will not complain
  to opers about clients who are xlined or blacklisted anyway (both of
  which silently reject).
- Remove invite_ops_only config option, forcing it to YES.
- Allow /invite (but not invex) to override +r, +l, +j in addition to +i.
- Add several new extensions, such as createoperonly.
- Merge whois notice extensions into one and move it from snomask +y to +W.

## charybdis-2.1.2

- Fix bug that could cause all hostmangled users to be exempted when a
  single ban exception existed on a channel.
- Tweak \s code a little.
- Add a minor clarification to the SGML docs.
- Avoid truncation in ip_cloaking (by removing components on the other side).
  Note that this may cause channel +bqeI modes set on such very long hosts
  to no longer match.

## charybdis-2.1.1

- Search the shortest list (user's/channel's) when looking up channel
  memberships.
- Make the SID-collision notice look right under all conditions.
- Move kills from services from +s to +k snomask.
- When no_tilde is present on an auth{} block, check the non-tilde version
  of the user@host against k:lines as well.
- Put full reason in the SQUIT reason when a server is rejected for
  insufficient parameters being passed to a command.
- Don't redirect users to an existing domain, irc.fi.
- Improve communication of servlink-related error messages.

## charybdis-2.1.0

- Our official website is now http://www.ircd-charybdis.org/.
- Make RPL_ISUPPORT (005 numeric) modularizable.
- Also do forwarding if the channel limit (+l) is exceeded.
- Don't count opers on service{} servers in /lusers.
- Allow servers to send to @#chan and +#chan.
- Allow +S clients (services) to send to channels and @/+ channels always.
- Allow normal match() on IP address also in /masktrace.
- Add new testmask from ratbox 2.2. Allows matches on nick, ip and gecos
  in addition to user and host, and is fully analogous to masktrace.
  The numeric has changed from 724 to 727 and fields in it have changed.
- Show IP addresses to opers in /whowas.
- Add extb_extgecos extban option ($x:nick!user@host#gecos), from sorcery
  modules.
- Add extb_canjoin extban option ($j:#channel), matches if the user is banned
  from the other channel.
- Allow opers to /who based on realhost.
- Allow opers to /masktrace, /testmask based on realhost.
- Add general::operspy_dont_care_user_info, limits operspy accountability to
  channel-related information.
- Make host mangling more reliable.
- Prevent ban evasion by enabling/disabling host mangling.
- Add EUID, sends real host and services account in the same command as other
  user information.
- Make it possible to send CHGHOST without ENCAP (fixes problems with old
  services).
- Allow service{} servers to manipulate the nick delay table (for "nickserv
  enforcement", aka SVSHOLD).
- Send server notices about connections initiated by remote opers network wide.
- Fix too early truncation of JOIN channel list.
- Make the newconf system available to modules.
- Add /stats s to the hurt module to list active hurts.
- Add general::servicestring, shown in /whois for opered services (+oS).
- Show real host/IP behind dynamic spoof in /whois to the user themselves
  and opers.
- Document option to disable nick delay.
- Improve logging of server connections.
- Clean up handling of hostnames in connect blocks.
- Remove support for resolving ip6.int, people should be using ip6.arpa.
- Unbreak --disable-balloc (useful for debugging with tools like valgrind).
- Make Solaris 10 I/O ports code compile.
- Add WEBIRC module to allow showing the real host/IP of CGI:IRC users.
- Comment out blacklist{} block in example confs, as AHBL requires
  notification before use.
- Fix some bugs relating to the resolver.

## charybdis-2.0.0

- Replace ADNS with a new smaller resolver from ircu and hybrid.
- Make services shortcuts (/chanserv etc) configurable in ircd.conf.
- Add extban: extensible +bqeI matching via modules. Syntax is
  $<type>[:<data>]. By default no modules are loaded.
- Add DNS blacklist checking.
- Change operator{} block user@host from host to orighost. This means that
  services/+h spoofs do not work in operator{} blocks; auth{} spoofs still
  work. Check your operator{} blocks!
- Split contrib/ into extensions/ and unsupported/.
- Change CHGHOST do show the change to all other clients on common channels
  with quit/join/mode.
- Add /rehash nickdelay to clear out the nickdelay tables.
- Glines are now disabled in the example confs.
- Show more error messages on stderr.
- Add OMODE command to extensions/ for easier oper mode hacking.
- Add HURT system to extensions/; this shuns clients matching certain host/ip
  unless and until they identify to services. Mainly intended for SorceryNet.
- Show SASL success and failure counts in /stats t.
- Allow more frequent autoconnects to servers.
- Messaging services by nickname no longer uses target change slots.
- Only accept SASL from servers in a service{} block.
- New auth{} flag need_sasl to reject users who haven't done SASL
  authentication.
- Expand blah.blah and blah:blah to *!*@... instead of ...!*@* for bans
- Don't allow opers to fake locops/operwall to +w.
- Documentation updates.
- Many bugfixes.

## charybdis-1.1.0

- Implement SAFELIST.
- Incorporate ircu's match() algorithm.
- Improve usermode modularization.
- Seperate server notices into a seperate snomask, freeing up many
  usermodes to be used.
- Add support for SIGNON originating from Hyperion2.
- Modularize many server notices into seperate modules.
- Add hooks for can_join and can_create_channel.
- Add support for SASL authentication.
- Add introduce_user hook for adding new messages when a user is bursted.
- Move a large part of the ircd into libcharybdis.
- Don't complain "unknown user mode" if a user tries to unset
  a mode they do not have access to.
- Update our challenge specification to the challenge implementation in
  ratbox 2.2 for interoperability.
- Make +f notices network-wide (local host, global host,
  global user@host, local class), other notices tied to +f remain local.
- Allow ENCAP REALHOST outside of netburst.
- Add general::global_snotices option to make server notices be
  network-wide or not.
- Add sno_farconnect.c to contrib, provides farconnect support.
  Could be useful for BOPM.
- Add sno_routing.c which displays information about netsplits, netjoins
  and the clients affected by them.
- Add CHANTRACE and TRACEMASK commands from ratbox 3.0
- Use IsOperAdmin() instead of IsAdmin() when sending admin-only messages,
  that way hidden admins get them too.
- Add m_error to core_module_table, somehow it was missing.
- Correct a format string bug that occurs when a read error is
  received.
- Add some logging in places where we drop servers and only notify
  server operators.
- Track hostmask limits based on a client's original host, if
  available.
- Move HIDE_SPOOF_IPS into the general {} block in ircd.conf

## charybdis-1.0.3

- Fix /invite UID leak. (Found by logiclrd@EFnet.)
- Incorporate ratbox bugfixes for the MONITOR system.
- Made show_ip() less braindead.
- Show real errno if we fail to connect to a server.
- Don't disclose server IP's when a connection fails.
- Do not show the channels a service is sitting in.
- Reverted the aline code from hybrid-7.2
- Make sure TS6 services are recognized properly if connected remotely.
- Tweak something in services support for cyrix boxes.

## charybdis-1.0.2

- Fix propagation of an empty SJOIN (permanant channels).
- Fix an exploit involving a malformed /trace request.
- Don't display a blank RPL_WHOISCHANNELS in a remote whois request.
- Allow modules to provide new usermodes.
- On a nickname collision, change the collided nick to their unique ID,
  if general::collision_fnc is enabled in the config.
- Don't allow UID lookups in /monitor + and /monitor s
- Fix a garbage issue with channel mode +j.
- Apply proper capability flags to the proper server in me_gcap().
- Use find_named_person() instead of find_person() in a nick collision.
- Prevent UID disclosure in cmode setting.
- Prevent UID disclosure to remote clients in /kick.
- Do not allow users to query via /whois <server> <UID>.
- Don't allow local users to use UID's in local usermode changes.
- Propagate +q lists on netjunction.
- Clear +q lists on a lowerTS SJOIN.
- Ported a generic k/d/x-line parser from hybrid-7.2 which resulted in
  duplicate code reduction.
- Fix linebuf raw code to not truncate lines longer than 512 bytes;
  improves ziplink reliability on net junction.
- Use find_named_person() vs find_person() in services alias code.
- Fix issue where channel forwarding token can be lost on net junction.
- Fix empty channel desync issues involving +P.
- Remove unused non-ENCAP CHGHOST support.
- Use TS6 form for SQUIT wallops.
- Propagate nickname changes for remote clients in TS6 form if possible,
  even if sent in TS5 format.
- Only clear oper_only_umodes for local clients on deoper.

## charybdis-1.0.1

- Display logged in status on non-local clients too.
- Documentation updates
- Fix a bug with forward target authorization.
- Fix a bug with mode propagation (+Q/+F).
- Change ERR_NOSUCHNICK to ERR_SERVICESOFFLINE in services aliases.
- Add remote rehashing.
- Document service { } blocks (u:lines on ircu).
- Document identify_service and identify_command in reference.conf.

## charybdis-1.0

- Implement channel mode +L for channel list limit exemptions.
- Implement channel mode +P primarily as a status mode, permanant 
  channel -- this is usually enforced via services registrations.
- Change behaviour of /stats p: now displays all staff members instead
  of local ones only.
- Make oper_list global, add local_oper_list for local traffic.
- Strip control codes from parts and quits.
- Add channel mode +c which strips control codes from messages sent to
  the channel.
- Add channel mode +g which enables free use of the /invite command.
- Add channel mode +z which sends rejected messages to channel ops.
  Could be useful for Q&A sessions or other similar events.
- Add channel quietmasks. These are recommended over the use of channel
  bans used to remove a user's ability to participate in the channel.
- Add channel join throttling mode, +j. Used to throttle channel join
  traffic, i.e. join/part flood attacks. Syntax: +j <joins>:<timeslice>
- Improvements to channel_modes(), from shadowircd -- allows for
  better construction of the mode string.
- Use the undernet throttle notice instead of bancache message when
  dealing with rejected clients. (stolen from ircu2.10.12)
- Add channel forwarding, via channel mode +f, behaves similarly to
  dancer-ircd version.
- Update example.conf to reflect AthemeNET changes. Original ratbox
  config is now reference.conf.
- Services account names are now tracked globally.
- Add channel mode +Q which disables the effects of channel forwarding
  on a temporary basis.
- Add channel mode +F which allows anybody to disable forwarding target
  authorisation, voluntarily on their channels.
- Make wallops behave like normal wallops.
- Add services aliases: /ns, /cs, /os, /nickserv, /chanserv, /operserv.
- Add simple hack that enables use of server password for automatic
  identify.
