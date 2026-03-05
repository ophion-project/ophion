# Ophion

Ophion is an IRC server for communities and teams, forked from
charybdis and extended with:

 * comprehensive IRCv3 support (see below),
 * the patent-unencumbered parts of the IRCX protocol
   (draft-pfenning-irc-extensions-04),
 * automatic SID generation and SVSSID collision negotiation for
   zero-config server linking,
 * reverse-DNS toggle (`rdns_lookups = yes|no`) for fast deployments,
 * **DNS over TLS** (`secure_dns = yes`) — all resolver queries encrypted
   via RFC 7858 DoT using wolfSSL; default resolver Cloudflare 1.1.1.1,
 * self-contained async DNS resolver with forward-confirmed reverse DNS
   (no external resolver library required — replaces the 1985 BSD libresolv heritage),
 * **DNSBL expansion** — per-zone `action = reject|warn|kline`, `duration`,
   `log`, and `enabled` flags; disabled zones skipped without config removal,
 * **`iplist{}` CIDR blocklists** — download a remote plain-text CIDR file at
   startup; IPs matched in memory before any DNS query fires, for maximum
   speed on known-bad ranges; async non-blocking download via curl/wget,
 * websocket transport support,
 * per-operation flood controls (KICK, MODE, PROP) with per-channel
   overrides via channel PROP keys, and oper/god-mode bypass,
 * dotless server names (`ircxserver01`, `leaf01`, etc.),
 * built-in permanently-reserved names (system, server, services, …),
 * automatic nick force-rename when a server link name collides with
   an existing user nickname,
 * built-in services runtime pause (`SVCPAUSE` / `SVCRESUME`) that
   suspends channel enforcement without touching `ircd.conf`,
 * a **scored content-based spam filter** (`m_spamfilter`) — rules
   accumulate scores across multiple matching patterns; only messages
   whose combined score meets a threshold are acted on, eliminating
   false positives from single-keyword matches.  Supports glob wildcards
   and POSIX extended regex, four action levels (warn/block/kill/kline),
   per-target filtering (channel/private/notice), and live runtime
   management via the `SPAMFILTER` operator command without REHASH.
   See `doc/spamfilter.md` for the full reference.
 * an interactive setup and configuration manager (`setup.py` — run from the repo root), and
 * a **Python 3 module bridge** — IRC modules can be written in Python using
   a decorator-based API identical in capability to C `.so` modules.

## IRCv3 Support

Ophion implements a broad set of IRCv3 capabilities. Capabilities marked
with (module) are provided by loadable modules and can be enabled or
disabled independently.

### Client Capabilities

| Capability | Module | Description |
|------------|--------|-------------|
| `account-notify` | core | Notifies clients when a user's account changes |
| `account-tag` | cap_account_tag | Adds account name as a message tag |
| `away-notify` | core | Notifies clients when a user goes/returns from away |
| `batch` | core | Groups related messages together |
| `cap-notify` | core | Notifies clients of capability changes |
| `chghost` | core | Notifies clients of hostname/username changes |
| `echo-message` | core | Echoes sent messages back to the sender |
| `extended-join` | core | Includes account and realname in JOIN messages |
| `invite-notify` | core | Notifies channel members when someone is invited |
| `labeled-response` | core | Associates responses with the command that caused them |
| `message-tags` | cap_message_tags | Enables message tags and the TAGMSG command |
| `msgid` | m_chathistory | Unique message identifiers on PRIVMSG/NOTICE |
| `multi-prefix` | core | Shows all prefix modes in NAMES and WHO |
| `sasl` | m_sasl_core | SASL authentication |
| `server-time` | cap_server_time | Adds server timestamp to messages |
| `setname` | core | Allows clients to change their realname |
| `standard-replies` | core | Standardised error/warning/note replies |
| `sts` | cap_sts | Strict Transport Security |
| `tls` | m_starttls | STARTTLS for connection encryption |
| `userhost-in-names` | core | Includes full user@host in NAMES replies |
| `draft/chathistory` | m_chathistory | Message history retrieval |
| `draft/event-playback` | m_chathistory | Event playback within history batches |
| `draft/multiline` | m_multiline | Multi-line message batches |
| `draft/read-marker` | m_read_marker | Read position synchronisation across sessions |
| `draft/typing` | core | Typing indicator notifications |
| `ophion/prop-notify` | cap_prop_notify | Notifies clients when a PROP key on a channel or user changes |

### IRCv3 Commands

| Command | Module | Description |
|---------|--------|-------------|
| `TAGMSG` | cap_message_tags | Send a message with tags but no text body |
| `SETNAME` | m_setname | Change your realname (GECOS) |
| `CHATHISTORY` | m_chathistory | Retrieve message history for a target |
| `MARKREAD` | m_read_marker | Get/set the read-marker position for a target |

### CHATHISTORY Subcommands

The `CHATHISTORY` command (requires `draft/chathistory` capability)
supports the following subcommands:

- `LATEST <target> * <limit>` -- most recent messages
- `LATEST <target> timestamp=<ts> <limit>` -- messages since a timestamp
- `BEFORE <target> timestamp=<ts> <limit>` -- messages before a timestamp
- `AFTER <target> timestamp=<ts> <limit>` -- messages after a timestamp
- `AROUND <target> timestamp=<ts> <limit>` -- messages around a timestamp
- `BETWEEN <target> timestamp=<ts1> timestamp=<ts2> <limit>` -- messages between two timestamps
- `TARGETS timestamp=<ts1> timestamp=<ts2> <limit>` -- list targets with recent history

Messages are delivered inside a `batch` of type `chathistory`. The server
advertises `CHATHISTORY=100` and `MSGREFTYPES=timestamp` in ISUPPORT.

### MARKREAD Command

The `MARKREAD` command (requires `draft/read-marker` capability) synchronises
the last-read position of a channel or DM across multiple sessions.

- `MARKREAD <target>` -- query the stored read marker
- `MARKREAD <target> timestamp=<ts>` -- update the read marker

Timestamps are monotonically increasing; stale updates are silently ignored
and the server replies with the newer stored value. On channel JOIN, the
server automatically sends a MARKREAD for the channel. Markers are stored
in-memory per-connection and cleared on disconnect.

### Multiline Messages (draft/multiline)

The `draft/multiline` capability (module m_multiline) allows clients to send
messages spanning multiple protocol lines, grouped inside a BATCH:

```
BATCH +ref draft/multiline <target>
@batch=ref PRIVMSG <target> :line 1
@batch=ref PRIVMSG <target> :line 2
@batch=ref;draft/multiline-concat PRIVMSG <target> :continued
BATCH -ref
```

- Lines with the `draft/multiline-concat` tag are appended to the previous
  line without a line break.
- Multiline-capable recipients receive the full BATCH; non-multiline
  clients receive merged fallback lines.
- Limits: `max-bytes=40000`, `max-lines=100` (advertised in the capability
  value).
- Supports both PRIVMSG and NOTICE (but not mixed within a single batch).
- Echo-message is fully supported for both multiline and fallback paths.

### ISUPPORT Tokens

The following ISUPPORT tokens are added by IRCv3 modules:

| Token | Value | Description |
|-------|-------|-------------|
| `CHATHISTORY` | `100` | Maximum messages per history request |
| `MSGREFTYPES` | `timestamp` | Supported message reference types |

## Oper Authentication

IRC operator authentication uses SASL, not the traditional OPER command.
Operators authenticate **during connection registration** (before the 001
Welcome) and receive oper status automatically.  The OPER command is a stub
that prints a notice directing users to SASL.

### Methods

| Method | Command | When to use |
|--------|---------|-------------|
| SASL PLAIN | `AUTHENTICATE PLAIN` | Password-based (any modern client) |
| SASL EXTERNAL | `AUTHENTICATE EXTERNAL` | TLS certificate fingerprint only |
| IRCX AUTH (shorthand) | `AUTH PLAIN I :…` / `AUTH EXTERNAL I` | Single-command alternative; no `CAP REQ :sasl` needed |

### SASL PLAIN (password)

```
CAP REQ :sasl
AUTHENTICATE PLAIN
AUTHENTICATE <base64(\0<blockname>\0<password>)>
```

Most clients (WeeChat, HexChat, irssi, ZNC) configure this natively via
their SASL settings.  Use the oper block name as the username.

### SASL EXTERNAL (certificate)

Requires a TLS connection with a client certificate.  The oper block must
have `certfp_only = yes` and a matching `fingerprint =` line.

```
AUTHENTICATE EXTERNAL
AUTHENTICATE =          # "=" triggers auto-discovery
```

### ircd.conf quick-start

```
# Password-based oper
operator "godoper" {
    user = "*@127.0.0.1";
    password = "$6$...mkpasswd -m sha512 output...";
    flags = encrypted;
    snomask = "+Zbfkrsuy";
    privset = "admin";
};

# Certificate-only oper (no password; any host)
operator "certoper" {
    fingerprint = "spki_sha512:deadbeef...128hexchars...";
    flags = certfp_only;
    snomask = "+Zbfkrsuy";
    privset = "admin";
};
```

Get your certificate fingerprint (SPKI-SHA512 — survives certificate renewal):

```sh
ophion-mkfingerprint spki_sha512 client.crt
```

See `doc/features/sasl.txt` for the full protocol reference,
`doc/features/oper-clients.txt` for per-client setup instructions
(WeeChat, irssi, mIRC, HexChat, AdiIRC, Textual, ZNC, Senpai), and
`doc/reference.conf` for all operator block options.

## Oper Configuration Flags

The following settings belong in the `general {}` block of `ircd.conf` and
control operator behaviour and server stability.  See `doc/reference.conf`
for the full commentary.

### Oper channel privileges

```
general {
    /* Automatically promote IRC operators on channel join.
     * Default: no */
    oper_auto_op = yes;

    /* Prevent non-opers from kicking, deoppping, or silencing opers.
     * Opers can still kick other opers; god mode (+G) overrides this.
     * Also lets all O-lined users speak in +m/+n channels.
     * Default: no */
    oper_kick_protection = yes;
};
```

The promotion level granted by `oper_auto_op` is controlled per-oper via
privset privileges:

| Privilege | Effect |
|---|---|
| `mode:auto_admin` | Auto-join with +q (channel-owner); full access. Overrides `mode:auto_op`. |
| `mode:auto_op` (without `mode:auto_admin`) | Auto-join with +o (chanop); access capped — cannot grant/receive +q. |
| Neither set + `oper_auto_op = yes` | Auto-join with +q; full access (default when no per-oper privilege is set). |

IRC server admins (`IsAdmin`) always receive +q regardless of the above.

### God mode (`+G`)

```
privset "admin" {
    privs = mode:god;   /* allows setting umode +G */
};
```

`mode:god` enables umode `+G`.  While active, the oper:
- Joins any channel ignoring bans, keys, invite-only, and limits.
- Changes any channel mode without being a member or op.
- Kicks any user from any channel, overriding `oper_kick_protection`.
- Sends to any channel regardless of `+m`/`+n`.
- Reads and writes any channel PROP or ACCESS entry from outside the channel.
- Auto-joins every channel with +q.

All god mode actions are logged to the oper snomask (`SNO_GENERAL`) for audit.

### Server-link backpressure

```
general {
    /* Hard cap on a server link's outbound sendq (bytes).
     * Link is dropped if exceeded.  0 = disabled.
     * Default: 10 MiB */
    server_max_sendq = 10485760;

    /* Log a warning when the sendq exceeds this % of server_max_sendq.
     * Default: 75 */
    server_sendq_warn_percent = 75;
};
```

### Full privilege reference

All available privset privilege tokens are documented in `doc/reference.conf`
under the `privset {}` block comment, including:

Privileges are organised into four namespaces — `oper:` (actions), `auspex:`
(visibility), `mode:` (self-applicable modes/behaviors), and `snomask:`.
See `doc/oper-guide/oprivs.rst` for the full reference.  Quick overview:

| Privilege | Purpose |
|---|---|
| `oper:general` | Baseline oper abilities; required for SVCPAUSE/SVCRESUME |
| `oper:admin` | Load/unload modules; server admin powers (does **not** set `+a` by itself — add `mode:admin` for that) |
| `oper:kill_local` | Kill users on this server |
| `oper:kill_global` | Kill users on any server (implies `oper:kill_local`) |
| `oper:ban_host` / `oper:ban_remove` | Set/remove K-lines and D-lines |
| `oper:ban_name` / `oper:resv` | Set/remove X-lines and RESVs |
| `oper:ban_global` | Remote KLINE/XLINE (requires shared{}) |
| `oper:routing` | Remote SQUIT / CONNECT |
| `oper:rehash` | REHASH config |
| `oper:die` | DIE and RESTART |
| `oper:operwall` | OPERWALL broadcast to all opers; subscribe to EVENT OPERWALL |
| `oper:mass_notice` | Masked NOTICE/PRIVMSG broadcasts and WALLOPS |
| `oper:spy` | Operspy — see through `+s` channels and invisible users |
| `oper:grant` | GRANT — modify another oper's live privilege set |
| `oper:privs` | `/stats o/O` access; shows privset name in `/whois` |
| `oper:testline` | `/testline` and `/testgecos` commands |
| `oper:cmodes` | Set restricted channel modes `+L` (limit propagation) and `+P` (permanent) |
| `oper:dehelper` | DEHELPER — remove helpop status from a user |
| `oper:extendchans` | EXTENDCHANS — temporarily raise a user's channel count limit |
| `auspex:oper` / `auspex:hostname` | See hidden opers / real hostnames |
| `auspex:umodes` | See other users' user modes (e.g. in `/whois`) |
| `auspex:cmodes` | See privileged channel modes hidden from non-members |
| `mode:admin` | Set umode `+a` (visible admin badge in `/whois`); combine with `oper:admin` for a fully visible admin; `oper:admin` **without** `mode:admin` creates a *hidden administrator* (full powers, no `+a` badge) |
| `mode:hidden` | Hide from `/stats p` (visible only to `auspex:oper` opers) |
| `mode:god` | Enable umode `+G` (god mode — join/speak/kick anywhere) |
| `mode:auto_op` | Auto-join with `+o`; caps god mode at chanop level |
| `mode:auto_admin` | Auto-join with `+q`; full owner access, overrides `mode:auto_op` |
| `mode:override` | Enable umode `+p` (channel override — join/speak despite restrictions) |
| `mode:anonkill` | Enable umode `+K` (KILL messages show `SYSTEM` instead of nick) |
| `mode:operpeace` | Immunity from kicks in `+M` (operpeace) channels |
| `mode:servnotice` | Set umode `+s` (server notices) |
| `mode:helpops` | Set umode `+H` (helpops status; listed in `/stats h`) |
| `snomask:nick_changes` | Receive server notices for nick changes |

## User Modes

### Standard User Modes

| Mode | Name | Oper-only | Description |
|------|------|-----------|-------------|
| `+i` | Invisible | No | Not shown in `/NAMES` or `/WHO` unless sharing a channel |
| `+w` | Wallop | No | Receive oper and server-generated WALLOPS messages |
| `+g` | Callerid (strict) | No | Block messages from users not on your `/ACCEPT` list |
| `+B` | Callerid (relaxed) | No | Block messages from users not sharing a channel and not accepted |
| `+R` | Regonly | No | Block messages from unregistered (unidentified) users |
| `+C` | No-CTCP | No | Block incoming CTCP requests (except ACTION) |
| `+D` | Deaf | No | Ignore all channel messages |
| `+Q` | Noforward | No | Unaffected by channel forwarding (`+f`) |
| `+Z` | SSL | No | Connected via TLS/SSL (set automatically; cannot be toggled) |
| `+a` | Admin | Yes | Marked as server admin in WHOIS; requires `mode:admin` privilege (see above) |
| `+l` | Locops | Yes | Receive LOCOPS (local oper notice) messages |
| `+s` | Servnotice | Yes | Receive server notices (see `/QUOTE HELP SNOMASK`) |
| `+p` | Operwall | Yes | Receive OPERWALL messages (oper-to-oper broadcast) |
| `+S` | Service | Yes | Marks client as a network service |

### IRCX User Modes

| Mode | Name | IRCX Spec | Description |
|------|------|-----------|-------------|
| `+z` | GAG | §7.2 | Silences user globally — all messages silently discarded. Oper-only set/unset. |

### Extension User Modes (loadable modules)

| Mode | Name | Module | Description |
|------|------|--------|-------------|
| `+G` | God mode | m_ircx_oper_godmode | Oper immunity to channel restrictions |
| `+K` | Anon-kill | m_ircx_anonkill | Hides oper identity from KILL notices |

## IRCX Protocol Support

Ophion implements channel modes, user modes, and commands from the IRCX
specification (draft-pfenning-irc-extensions-04). All IRCX features are
provided as loadable modules and can be enabled/disabled independently.

### IRCX Pre-registration Probe (ISIRCX)

Per §3 of the IRCX draft, a client may probe for IRCX support before
completing registration by sending:

```
MODE <nick> ISIRCX
```

or the shorter form `MODE ISIRCX`.  Ophion responds with `800 RPL_IRCX`
to confirm support.  All other `MODE` usage before registration still
returns `451 ERR_NOTREGISTERED`.

### IRCX Channel-context Nick Targeting (PRIVMSG)

Ophion supports IRCX-style targeted channel messages:

```
PRIVMSG #channel nick1 nick2 :message text
```

Each named nick must be a member of the channel; non-members receive
`441 ERR_USERNOTINCHANNEL`.  The message is delivered privately to each
target with the channel name as context, letting clients display it in
the channel window.

### IRCX Channel Modes

| Mode | Name | IRCX Spec | Description |
|------|------|-----------|-------------|
| `+a` | AUTHONLY | 8.1.15 | Only authenticated (services-identified) users may join |
| `+d` | CLONEABLE | 8.1.16 | Channel creates numbered clones when full |
| `+E` | CLONE | 8.1.17 | Marks channel as a clone of a CLONEABLE channel (IRCX `+e` remapped to avoid ban exception conflict); when a new clone is created the server broadcasts `CLONE #parent #clone` to all members of the parent channel |
| `+f` | NOFORMAT | 8.1.10 | Raw text only, clients should not apply formatting |
| `+h` | HIDDEN | 8.1.3 | Not in LIST/LISTX but queryable if channel name is known |
| `+u` | KNOCK | 8.1.9 | Enables KNOCK notifications to channel hosts/owners |
| `+w` | NOWHISPER | - | Disables the WHISPER command in the channel |
| `+x` | AUDITORIUM | 8.1.12 | Only operators visible; JOIN/PART/QUIT hidden for non-ops |
| `+z` | SERVICE | 8.1.14 | Indicates a service is monitoring the channel (oper-only) |

#### Channel Visibility Model

The IRCX draft defines four mutually exclusive visibility levels:

| Visibility | Mode | Description |
|------------|------|-------------|
| PUBLIC | (none) | Default. Visible in LIST, all data queryable. |
| PRIVATE | `+p` | Listed, but properties restricted to non-members. |
| HIDDEN | `+h` | Not in LIST, but queryable if channel name is known. |
| SECRET | `+s` | Not visible to non-members at all. |

When `+h` is set, `+p` and `+s` are automatically cleared. These modes
are mutually exclusive per the IRCX draft.

### IRCX Commands

| Command | Module | Description |
|---------|--------|-------------|
| `AUTH` | m_ircx_auth | IRCX authentication mechanism |
| `CREATE` | m_ircx_create | Create channel with initial modes (fails if channel exists) |
| `LISTX` | m_ircx_listx | Extended channel listing with filters (`>N`, `<N`, `C>N`, `C<N`, `T>N`, `T<N`, `TOPICONLY`, glob) |
| `MODEX` | m_ircx_modex | Query or set channel/member modes by IRCX name instead of single-letter IRC codes |
| `PROP` | m_ircx_prop | Get/set/list properties on channels, users, and accounts |
| `WHISPER` | m_ircx_whisper | Private message to a specific channel member |
| `ACCESS` | m_ircx_access | Channel access list management (OWNER/HOST/VOICE/DENY/GRANT); persists to services DB for registered channels |
| `EVENT` | m_ircx_event | Oper event subscription system (CHANNEL/MEMBER/USER/SERVER/OPERSPY) |
| `GAG` | m_ircx_oper | Toggle or set GAG mode on a user (oper-only) |
| `OPFORCE` | m_ircx_oper | Unified oper channel force: JOIN/OP/KICK/MODE (oper+admin) |

### Property System (PROP)

The PROP command provides a key-value property system for channels and users.

#### PROP Verb Reference

| Form | Verb | Description |
|------|------|-------------|
| `PROP #chan` | list | List all properties (custom and built-in) — returns 818/819 |
| `PROP #chan key` | get | Read a single named property — returns 818/819 or **919** if absent |
| `PROP #chan key*` | list | Wildcard GET (returns all matching keys; empty result = 819 only) |
| `PROP #chan key :value` | set | Write a property value (chanop or higher required) |
| `PROP #chan key :` | delete | Delete a property by writing an empty value |

> **Note on `919 ERR_PROP_MISSING`:** Reading a specific, non-wildcard key that
> does not exist returns `919 ERR_PROP_MISSING` rather than an empty 819 end.
> Wildcard patterns and the delete form (`key :`) are exempt — an empty wildcard
> result is valid, and deleting a non-existent key is a harmless no-op.

The PROP command provides a key-value property system for channels and users.

**User profile properties** (m_ircx_prop_user_profile):
`URL`, `GENDER`, `PICTURE`, `LOCATION`, `BIO`, `REALNAME`, `EMAIL`

**Channel built-in properties** (m_ircx_prop_channel_builtins):

| Property | Access | Description |
|----------|--------|-------------|
| `OID` | read-only | Object ID (channel name) |
| `NAME` | read-only | Channel name |
| `CREATION` | read-only | Channel creation timestamp (Unix) |
| `TOPIC` | read-only | Mirrors the current channel topic |
| `MEMBERCOUNT` | read-only | Current member count |
| `MEMBERKEY` | chanop read/write | Mirrors `+k` channel key |
| `MEMBERLIMIT` | chanop read/write | Mirrors `+l` member limit; writing sets/clears `+l` |
| `PICS` | chanop read/write | Content-rating string (e.g. `"GA"`, `"PG"`, `"R"`) |
| `LAG` | chanop read/write | Per-channel fake-lag in seconds (integer 0–2); adds fake send delay for all channel messages |
| `CLIENT` | chanop-only read/write | Arbitrary channel metadata string; hidden from non-operators |

**Channel keys** (m_ircx_prop_ownerkey, m_ircx_prop_opkey):
`OWNERKEY`, `OPKEY` -- grant channel-owner (+q) or chanop (+o) on join

**Entity properties**: Account, channel, and user entity properties
via m_ircx_prop_entity_account, m_ircx_prop_entity_channel,
m_ircx_prop_entity_user.

**Microsoft Comic Chat** (m_ircx_comic):
`MCC` (character data), `MCCGUID` (character GUID), `MCCEX` (expression/gesture data).
Advertised via ISUPPORT `COMICCHAT`. Enables full Microsoft Chat/Comic Chat
character metadata support.

### LISTX Filters

The `LISTX` command accepts a comma-separated list of filters. All filters
must match for a channel to appear in the output.

| Filter | Description |
|--------|-------------|
| `>N` | Channels with more than N members |
| `<N` | Channels with fewer than N members |
| `C>N` | Channel created more than N seconds ago |
| `C<N` | Channel created less than N seconds ago |
| `T>N` | Topic set more than N seconds ago |
| `T<N` | Topic set less than N seconds ago |
| `TOPICONLY` | Only channels that currently have a topic |
| `#pattern` | Channel name matches a glob pattern (e.g. `#chat*`) |

Example:

```
LISTX >5,TOPICONLY,#dev*
```

Returns channels with more than 5 members that have a topic and whose name
matches `#dev*`.

Replies use numerics 811 (LISTXSTART), 812 (LISTXENTRY), 813 (LISTXPICS),
816 (LISTXTRUNC if truncated), and 817 (LISTXEND).

### MODEX Command

`MODEX` queries or sets channel and member modes using IRCX named modes
instead of single IRC2 mode letters.

```
MODEX <channel> [+|-<MODENAME> ...]
MODEX <channel>,<nick> [+|-<MODENAME> ...]
```

With no mode argument, lists the currently active modes by name. Channel mode
names map directly to their IRC mode letter equivalents:

| MODEX name | Mode | Notes |
|------------|------|-------|
| `PUBLIC` | (clear visibility flags) | Removes PRIVATE/HIDDEN/SECRET |
| `PRIVATE` | `+p` | |
| `HIDDEN` | `+h` | requires m_ircx_modes |
| `SECRET` | `+s` | |
| `MODERATED` | `+m` | |
| `TOPICOP` | `+t` | |
| `INVITEONLY` | `+i` | |
| `NOEXTERN` | `+n` | |
| `KNOCK` | `+u` | requires m_ircx_modes |
| `AUTHONLY` | `+a` | requires m_ircx_modes |
| `NOFORMAT` | `+f` | requires m_ircx_modes |
| `CLONEABLE` | `+d` | requires m_ircx_modes |
| `AUDITORIUM` | `+x` | requires m_ircx_auditorium |
| `NOWHISPER` | `+w` | requires m_ircx_whisper |
| `REGISTERED` | `+r` | oper-only |
| `SERVICE` | `+z` | oper-only |
| `CLONE` | `+E` | oper-only |

Member mode names for `<channel>,<nick>` targets:

| MODEX name | Mode |
|------------|------|
| `OWNER` | `+q` |
| `HOST` | `+o` |
| `VOICE` | `+v` |

Examples:

```
MODEX #chat                       (list channel modes by name)
MODEX #chat +MODERATED -TOPICOP   (set/unset modes by name)
MODEX #chat +PUBLIC               (clear all visibility flags)
MODEX #chat,Alice                 (list Alice's member modes)
MODEX #chat,Alice +HOST           (give Alice chanop by name)
```

Replies: `806 RPL_MODEXLIST` and `807 RPL_MODEXEND`.

### IRCX Module List

All IRCX functionality is provided by loadable modules in `modules/`:

| Module | Description |
|--------|-------------|
| m_ircx_access | ACCESS command and channel access lists |
| m_ircx_auditorium | Auditorium mode (+x) |
| m_ircx_auth | AUTH command |
| m_ircx_base | IRCX base protocol negotiation |
| m_ircx_comic | Microsoft Comic Chat character metadata |
| m_ircx_create | CREATE command |
| m_ircx_event | EVENT command for oper monitoring |
| m_ircx_listx | LISTX extended channel listing |
| m_ircx_modes | Core IRCX channel modes (+u/+h/+a/+d/+E/+f/+z) |
| m_ircx_oper | GAG user mode (+z) and OPFORCE command |
| m_ircx_prop | PROP command core |
| m_ircx_prop_ownerkey | OWNERKEY channel property |
| m_ircx_prop_channel_builtins | OID/NAME/CREATION/TOPIC/MEMBERCOUNT/MEMBERKEY/MEMBERLIMIT/PICS/LAG/CLIENT properties |
| m_ircx_prop_entity_account | Account entity properties |
| m_ircx_prop_entity_channel | Channel entity properties |
| m_ircx_prop_entity_user | User entity properties |
| m_ircx_prop_member_of | MEMBER_OF channel property |
| m_ircx_prop_onjoin | ONJOIN channel property |
| m_ircx_prop_onpart | ONPART channel property |
| m_ircx_prop_opkey | OPKEY channel property |
| m_ircx_prop_user_profile | User profile properties |
| m_ircx_whisper | WHISPER command and +w mode |

## Flood Controls

Ophion provides per-operation rate limiting for KICK, MODE, and PROP SET
operations, in addition to the existing packet-level flood controls.

### Server-global limits (ircd.conf `general{}`)

```
kick_flood_count = 5;   /* max KICKs per window          */
kick_flood_time  = 15;  /* window size in seconds         */
mode_flood_count = 10;
mode_flood_time  = 30;
prop_flood_count = 10;
prop_flood_time  = 30;
```

Setting a count to `0` disables the corresponding limit.

### Per-channel overrides (PROP keys)

Channel operators can apply a _stricter_ (lower-rate) limit for their channel
by setting the `KICKFLOOD`, `MODEFLOOD`, or `PROPFLOOD` PROP key in `N/T`
format (N operations per T seconds):

```
PROP #chan SET KICKFLOOD 3/10
PROP #chan SET MODEFLOOD 5/60
```

The effective limit for any operation is the stricter of the server-global
and per-channel limits.

### Oper bypass

 * Clients with the `mode:god` privilege are always exempt.
 * General IRC operators are exempt when `no_oper_flood = yes` is set in
   `general{}`.

## Server Linking

Ophion supports TS6 server linking with automatic SID generation:

 * If no `sid =` is set in `serverinfo{}`, a SID is deterministically
   derived from the server name using FNV-1a (12,960 possible values).
 * The `AUTOSID` capability is advertised during the CAPAB exchange.
 * When a connecting server's auto-generated SID collides with one
   already on the network, the hub sends `SVSSID :<new_sid>` to assign
   an available SID before disconnecting.  The leaf adopts the new SID
   and reconnects automatically.
 * Explicit `sid = "XYZ";` in `serverinfo{}` always takes precedence.

### Server-Link Transport Upgrades

When both ends of a server link support optional transport capabilities,
Ophion upgrades the link after the initial plain-text handshake:

| Capability | Command | Description |
|------------|---------|-------------|
| `ZSTD` | `STARTCOMPRESS` | zstd stream compression (requires libzstd at build time) |
| `MSGPACK` | `STARTMSGPACK` | MessagePack binary framing (always compiled; no external dependency) |

Both upgrades use a "last plain-text line" handshake: the initiating
server sends `STARTCOMPRESS` or `STARTMSGPACK` as the final plain-text
line, then switches its send path to the new format immediately. The
receiving server mirrors the command back and activates both directions
at the same time.

**MessagePack framing** replaces `\r\n`-delimited IRC text with compact
4-byte-length-prefixed binary frames.  Each frame carries a msgpack
`fixarray(3)` of `[origin|nil, command, [params…]]`.  No external
library is required.

**zstd compression** wraps the raw byte stream in zstd frames for
bandwidth savings, especially during server bursts.  It requires
`libzstd` at build time and the `compressed;` flag in the `connect{}`
block (see `doc/oper-guide/config.rst`).

The two transports are mutually exclusive: if zstd compression is
active on a link, MessagePack framing is not activated.  In practice,
msgpack framing reduces per-message overhead while zstd is better suited
for high-volume burst scenarios.

### Dotless server names

Server names do not require a domain suffix.  Simple hostnames like
`ircxserver01` or `leaf02` are fully supported.  When a dotless name collides
with an existing user nickname, the user is automatically force-renamed and
notified; the link is not rejected.

Dotless names are checked against the RESV system (channel operator RESVs)
**and** a set of permanently built-in reserved names that can never be used
as a server name or user nickname:

| Reserved | Reserved | Reserved |
|----------|----------|----------|
| system   | server   | services |
| global   | localhost | ircd    |

### Minimal link configuration

```
/* hub */
class "servers" { ping_time = 30; max_number = 20; sendq = 2097152; };
connect "leaf.example.com" {
    host = "10.0.0.2";
    send_password = "linkpass";
    accept_password = "linkpass";
    port = 6667;
    class = "servers";
};

/* leaf */
connect "hub.example.com" {
    host = "10.0.0.1";
    send_password = "linkpass";
    accept_password = "linkpass";
    port = 6667;
    class = "servers";
};
```

### Configuration

 * `rdns_lookups = yes|no` in `general{}` — disable reverse DNS
   lookups for faster connections (defaults to `yes`).
 * Server names may be simple hostnames without dots (`leaf01`, `ircxserver01`).

## Configuration Tool

**Start here:** `setup.py` in the root of the repository is the main entry
point for setting up and managing your Ophion server.  It edits `ircd.conf`
without destroying comments or custom formatting, and covers every day-to-day
admin task without requiring manual config file editing.

### Quick start

```sh
# First-time setup wizard (run from the repo root)
python3 setup.py

# Manage an existing configuration
python3 setup.py --manage

# Full control — every available option
python3 setup.py --mode advanced
```

### Wizard modes

| Mode | Description |
|------|-------------|
| `simple` | Essential settings only (server name, admin, one port, one oper) |
| `intermediate` | Adds flood limits, TLS, server links |
| `advanced` | Full access to all settings, privsets, certfp, Let's Encrypt |

### Features

 * **Server info** — name, description, network name, admin contacts.
 * **Listen ports** — add/remove plain, TLS, and WebSocket listeners.
 * **Flood limits** — KICK/MODE/PROP flood counts and window sizes.
 * **Operators** — add, remove, list operators; choose from suggested
   privsets (`oper`, `admin`, `god`) or define custom ones.  Supports
   both encrypted (SHA-512 crypt) and plaintext passwords, plus CertFP
   fingerprint authentication.
 * **Server links** — add, remove, list connect blocks.  Supports
   encrypted password, plaintext password, CertFP-only, and
   CertFP + password authentication.  Includes server-link transport
   module configuration (MessagePack framing, zstd compression, MSEQ).
 * **TLS / SSL** — generate self-signed certificates or obtain a free
   certificate from Let's Encrypt (certbot is auto-installed if absent
   on apt/yum/dnf/pacman/apk/zypper/brew/pkg systems).  DH parameters
   are generated automatically.
 * **IRCX Modules** — configure every IRCX module in one place: channel
   modes (`+u`/`+h`/`+a`/`+d`/`+E`/`+f`/`+z`/`+x`/`+w`), commands
   (`AUTH`, `CREATE`, `LISTX`, `MODEX`, `PROP`, `WHISPER`, `ACCESS`,
   `EVENT`, `GAG`, `OPFORCE`), the full PROP property system and all
   sub-modules, oper auto-op/kick-protection, god mode, and more.
   Includes a "Load all recommended modules" one-step option.
 * **Keep-alive crontab** — installs a one-liner cron job that restarts
   Ophion every minute if it is not running (main menu only).
 * **Password hashing** — SHA-512 crypt is computed in-process using
   the Python standard library or `ophion-mkpasswd`.  No external tools
   are required.
 * **CertFP fingerprint** — uses `ophion-mkfingerprint` (wolfCrypt-based)
   to compute the SHA-512 fingerprint of a PEM certificate for use in
   `operator{}` or `connect{}` blocks.
 * **DH parameters** — uses `ophion-mkdhparam` to instantly emit a
   pre-computed RFC 3526 FFDHE safe-prime group — no slow prime search.
   `ophion-mkdhparam` is a wolfCrypt-native DH parameter generator;
   wolfSSL ships no equivalent of `openssl dhparam`, so this tool fills
   a genuine gap for any project using wolfSSL as its TLS library.

## Ban Persistence

Ophion stores K-lines, D-lines, X-lines, RESVs, and GAGs in a local SQLite
database (`etc/ban.db`) so they survive server restarts and are reloaded
automatically on startup — no manual flatfile editing required.

### Architecture

The implementation lives entirely in `ircd/bans_db.c` and is opened as a
direct SQLite3 connection *inside* the ircd process, matching the approach
already used by the services database (`ircd/services_db.c`).  This replaces
the old `bandb` helper subprocess that communicated with the ircd over a
Unix socket pair using a letter-coded IPC protocol.

| Old (charybdis) | New (Ophion) |
|-----------------|--------------|
| Separate `bandb` process | In-process SQLite connection |
| Letter-coded IPC (`A`, `D`, `L`, …) | Direct `sqlite3_*` API calls |
| Pending-write list for crash safety | WAL-mode journal (SQLite built-in) |
| Deferred consistency guarantees | Synchronous, always consistent |
| fork/exec on every ircd start | Opened once at startup |

### Database layout

Five tables share an identical column schema:

| Column | Type | Description |
|--------|------|-------------|
| `mask1` | TEXT | Primary mask: user (KLINE), IP/CIDR (DLINE), gecos (XLINE), nick/chan (RESV), user@host (GAG) |
| `mask2` | TEXT | Secondary mask: host (KLINE only); empty for all other types |
| `oper` | TEXT | Oper account that set the ban |
| `reason` | TEXT | Ban reason shown to users |
| `set_at` | INTEGER | Unix timestamp when the ban was set |
| `perm` | INTEGER | 1 = permanent (survives automatic expiry scans) |
| `expire_at` | INTEGER | Absolute expiry unix timestamp; 0 = no auto-expiry |

Duplicate `(mask1, mask2)` pairs are replaced atomically via `INSERT OR
REPLACE`, so setting the same ban twice is always safe and idempotent.

### Lifecycle

1. **Startup** — `bans_db_init()` opens or creates `ban.db` in WAL mode and
   pre-compiles 15 prepared statements (one INSERT, one DELETE, one SELECT
   per ban type).  `rehash_bans()` is called immediately after, which runs
   `bans_db_apply_all()` to load all stored bans into memory.

2. **Adding a ban** — `bans_db_add()` executes the pre-compiled INSERT
   statement synchronously before returning to the oper.

3. **Removing a ban** — `bans_db_del()` executes the DELETE statement.

4. **REHASH / restart** — `bans_db_apply_all()` clears the in-memory ban
   lists (`clear_out_address_conf_bans()`, `clear_s_newconf_bans()`) then
   replays every non-GAG row from the database.  GAG entries are loaded
   separately via `bans_db_load_gags()`.

### ircd.conf settings

```
general {
    /* Required for single-server deployments.
     * Without this, KLINE/XLINE reject permanent bans with
     * "Cannot set a permanent global ban". */
    use_propagated_bans = no;
};

privset "admin" {
    /* oper:resv must be present to allow RESV bans. */
    privs = oper:ban_host, oper:ban_remove, oper:ban_name, oper:resv, ...;
};
```

Multi-server networks that propagate bans via the `BAN` server command should
leave `use_propagated_bans` at its default (`yes`).

## TLS / SNI per Listener

Ophion supports per-listener TLS certificates via the TLS Server Name
Indication (SNI) extension.  Each `listen {}` block may carry its own
certificate and private key, and optionally declare the hostname it should
serve.  Clients that include a matching hostname in the TLS SNI extension
receive that listener's certificate instead of the global default loaded
by `ssld`.

```
/* listener serving irc.example.com */
listen {
    port    = 6697;
    ssl     = yes;
    ssl_cert   = "/etc/letsencrypt/live/irc.example.com/fullchain.pem";
    ssl_key    = "/etc/letsencrypt/live/irc.example.com/privkey.pem";
    sni_name   = "irc.example.com";
};

/* same machine, different brand — different cert */
listen {
    port    = 6697;
    host    = "198.51.100.20";
    ssl     = yes;
    ssl_cert   = "/etc/letsencrypt/live/chat.example.org/fullchain.pem";
    ssl_key    = "/etc/letsencrypt/live/chat.example.org/privkey.pem";
    sni_name   = "chat.example.org";
};
```

The certificate association is sent to `ssld` on startup and on every
`REHASH`.  Clients that do not send an SNI extension, or that send an
unrecognised hostname, fall back to the global certificate.

## Load Balancer Support (PROXY Protocol v2)

Ophion can be deployed behind AWS Network Load Balancer, HAProxy, or any
other proxy that supports the **PROXY protocol v2** binary header format.
When `proxy = yes` is set on a listener, Ophion reads the PROXY v2 header
from every new connection before any IRC processing, extracts the real
client IP address, and uses it for all subsequent purposes — DNS reverse
lookup, D-line/K-line matching, throttle checks, WHOIS display, and UID
propagation to linked servers.

### Configuration

```
/* Listener that expects PROXY v2 headers from the load balancer */
listen {
    port  = 6667;
    proxy = yes;
};

listen {
    port  = 6697;
    ssl   = yes;
    proxy = yes;        /* PROXY header arrives before TLS ClientHello */
};

/* Only connections from these IPs may send PROXY headers.
 * Connections from any other source on a proxy listener are silently dropped. */
proxy_trusted {
    ip = "10.0.0.0/8";         /* AWS NLB private IP range      */
    ip = "192.168.1.100/32";   /* HAProxy node                  */
};
```

### How it works

1. The load balancer accepts the client's TCP connection and forwards it to
   Ophion with a 16–52 byte PROXY v2 binary header prepended to the stream.
2. Ophion's `proxy_v2_read_cb` reads and validates the header (signature,
   version, length), then extracts the real client IP and port.
3. The client's stored IP, `sockhost`, and `host` fields are all updated to
   the real IP.  Unless `disable_auth = yes` is set in `general{}`, in-process
   rDNS and DNSBL checks are then run against the real IP.  When
   `disable_auth = yes`, all auth checks are skipped and the client is accepted
   immediately — useful for test environments or closed deployments where the
   spoofed IP may not be rDNS reachable.
4. D-line, reject-cache, and throttle checks are re-run against the real IP
   after the header is consumed.
5. For `ssl = yes` listeners, the PROXY header is consumed from the raw TCP
   stream *before* handing the socket to `ssld`, so `ssld` sees the stream
   starting at the TLS `ClientHello`.  This means client TLS certificate
   fingerprints (`certfp`) work correctly end-to-end.

### Platform compatibility

| Platform | Mechanism | TLS pass-through | IRC TLS certfp |
|----------|-----------|------------------|----------------|
| **AWS Network Load Balancer** | Native PROXY v2 per target group | Yes (TCP mode) | Yes |
| **HAProxy** | `send-proxy-v2` on `server` lines | Yes | Yes |
| **nginx** | `proxy_protocol on` (v1 only) | Not supported | No |
| **AWS Application Load Balancer** | X-Forwarded-For only; no PROXY | No (HTTP only) | No |
| **Azure Load Balancer Standard** | Pure NAT; no PROXY protocol | Direct (no LB aware) | Yes (direct) |
| **Azure App Gateway + HAProxy** | HAProxy intermediary with PROXY v2 | Yes | Yes |

### AWS NLB quick-start

1. Create a **Network Load Balancer** (not ALB).
2. Add a TCP listener on port 6667/6697.
3. Create a **target group** with protocol **TCP** and target port 6667/6697.
4. Enable **PROXY Protocol v2** on the target group (Attributes → Proxy Protocol v2).
5. Add your Ophion instance as a target.
6. Add the NLB's **private IP range** (shown on the LB's network interface) to
   `proxy_trusted {}` in `ircd.conf`.
7. Set `proxy = yes` on the corresponding listener and `REHASH`.

### Security model

The `proxy_trusted {}` CIDR list is the single trust anchor.  Any connection
arriving on a `proxy = yes` listener from an IP **not** in `proxy_trusted`
is dropped silently with a log entry — no IRC banner is sent.  This prevents
untrusted clients from spoofing their IP by crafting a PROXY header.

See `doc/oper-guide/config.rst` for the full deployment guide including
Azure and HAProxy reference configurations.

### Configuration note

Directives within a `listen {}` block are **order-independent**.  In
particular, `proxy = yes` may appear before or after `port =` (or
`sslport =`) — the proxy flag is applied after all directives in the
block have been parsed.

## Built-in Services

Ophion includes NickServ, ChanServ, MemoServ, HostServ, and OperServ
directly inside the IRC server — no external services daemon is
required.  Services state is stored in a SQLite database and replicated
across servers via the `SVCS*` server-to-server protocol.

Enable services in `ircd.conf`:

```
services {
    enabled             = yes;
    hub                 = yes;     /* yes on the authoritative hub */
    db_path             = "/usr/local/etc/services.db";
    nick_expire_days    = 30;
    chan_expire_days    = 60;
    enforce_delay_secs  = 30;
    maxnicks            = 10;
    maxmemos            = 20;
    registration_open   = yes;
};
```

See `doc/features/services.txt` for the full command reference.

### Services runtime pause

IRC operators can suspend services enforcement at runtime without
touching `ircd.conf` or requiring a REHASH:

```
SVCPAUSE          — pause enforcement on this server only
SVCPAUSE GLOBAL   — pause enforcement network-wide
SVCRESUME         — resume enforcement on this server
SVCRESUME GLOBAL  — resume enforcement network-wide
```

While paused, the server behaves as if services are not running:
channel AKICK and `+a` (AUTHONLY) access control are not enforced,
auto-mode grants (+o/+v on join) are not applied, and MODELOCK is not
re-applied.  Account lookups, `IDENTIFY`, `REGISTER`, and all database
writes continue to work normally.

The pause survives `REHASH` and must be explicitly cleared with
`SVCRESUME`.  A `WALLOPS` notice is broadcast to all opers on both
pause and resume.  Requires the `oper:general` privilege.

## Python Module Support

Ophion can load IRC modules written in Python 3.  Python modules live in
`{prefix}/modules/python/` and are loaded/unloaded exactly like C modules:

```
/modload m_example.py
/modunload m_example.py
```

### Writing a Python module

Drop a `.py` file in `{prefix}/modules/python/`.  Import the `ophion`
package and use the decorator API to register commands, hooks, and timers:

```python
import ophion
from ophion import me, log

# Shown in MODLIST output — use plain names, not __version__/__description__
version     = "1.0"
description = "Hello world demo module"

def modinit():
    log(f"hello_world: loaded on {me.name}")
    # Imperative one-shot: fire once after 5 seconds
    ophion.schedule_once("hello_startup", _greet, delay=5)
    return True           # return False to abort load

def moddeinit():
    log("hello_world: unloading")

def _greet():
    ophion.snote("hello_world module is ready")

@ophion.command("HELLO", handlers=["user", "oper"], min_params=0)
def cmd_hello(client, source, parc, parv):
    """Reply to /HELLO with a greeting."""
    client.notice(f"Hello from {me.name}!")

@ophion.hook("channel_join")
def on_join(data):
    log(f"{data.client.name} joined {data.chptr.name}")

@ophion.timer(interval=300, name="hello_heartbeat")
def heartbeat():
    """Fires every 5 minutes while the module is loaded."""
    log("hello_world: heartbeat")
```

### Command handler signature

Every function decorated with `@ophion.command` receives **four** positional arguments:

```python
def my_handler(client, source, parc, parv):
    #            ^       ^       ^     ^
    #            |       |       |     list of str params
    #            |       |       param count (int)
    #            |       effective source (after ENCAP routing etc.)
    #            connection that sent the line
```

Both `client` and `source` are `Client` proxy objects.  For a locally-connected
user sending a command directly they will be the same object.  Always use
`source` as the target for replies.

### Available handlers

`handlers` is a list of one or more of:
`"unregistered"`, `"user"`, `"rclient"`, `"server"`, `"encap"`, `"oper"`.

### Module metadata and MODLIST

Python modules appear in `MODLIST` (the `MODLIST` oper command) alongside C
modules, with their name, load address, version, and description.  Set the
plain `version` and `description` module-level attributes — **not** the dunder
`__version__`/`__description__` forms — so pymod.c can read them:

```python
version     = "1.0"
description = "My IRC module"
```

If these are absent the entry shows `<python>` / `<Python module>` as
fallbacks.

Note: `/stats m` shows **command usage counts** (how many times each IRC
command was invoked), not the module list.

### `ophion` API reference

#### Server and lookup functions

| Symbol | Description |
|--------|-------------|
| `me.name` / `me.id` | Local server name / SID |
| `find_client(nick)` | Look up a `Client` by nick or UID |
| `find_named_client(name)` | Look up a `Client` by nick only (no UID) |
| `find_channel(name)` | Look up a `Channel` by name |
| `sendto_one(client, text)` | Send a raw IRC line to one client |
| `sendto_channel(channel, text)` | Send a raw IRC line to all local members |
| `log(msg, level="main")` | Write to the ircd log (`"main"` or `"server"`) |
| `snote(msg)` | Broadcast a server notice (SNO_GENERAL) to opers |

#### Client properties (read-only)

| Property | Type | Description |
|----------|------|-------------|
| `client.name` | str | Nick |
| `client.host` | str | Displayed hostname |
| `client.sockhost` | str | Real IP/hostname |
| `client.username` | str | Ident/username |
| `client.info` | str | Real name (GECOS) |
| `client.id` | str | UID |
| `client.suser` | str | Services account name (empty if not logged in) |
| `client.is_oper` | bool | True if the client has oper privileges |
| `client.is_person` | bool | True if fully registered IRC user |
| `client.is_local` | bool | True if directly connected to this server |

#### Client methods

| Method | Description |
|--------|-------------|
| `client.send(text)` | Send a raw IRC protocol line |
| `client.notice(text)` | Send a `NOTICE` from the server |
| `client.numeric(num, *args)` | Send a numeric reply |
| `client.set_suser(account)` | Set services account; `""` to log out. Fires `h_account_login`. Local clients only. |
| `client.set_vhost(host)` | Change displayed hostname. Broadcasts CHGHOST. Local clients only. |
| `client.disconnect(reason)` | Disconnect the client. Pointer is invalid afterwards. Local clients only. |

#### Channel properties and methods

| Symbol | Description |
|--------|-------------|
| `channel.name` | Channel name string |
| `channel.topic` | Current topic (empty string if none) |
| `channel.member_count` | Number of local + remote members |
| `channel.send(text)` | Send a raw line to all local members |
| `channel.set_topic(text, setter=None)` | Set topic and notify local members. `setter` defaults to `me.name`. |

#### Timer / scheduler API

| Symbol | Description |
|--------|-------------|
| `@ophion.timer(interval, name, once)` | Decorator: register a periodic (or one-shot) callback |
| `ophion.schedule(name, fn, interval)` | Imperative: register or replace a repeating timer |
| `ophion.schedule_once(name, fn, delay)` | Imperative: one-shot timer |
| `ophion.cancel_timer(name)` | Cancel a named timer; returns `True` if found |

`interval` / `delay` must be between 1 and 86 400 seconds.  Up to 64 named
timers may be active simultaneously across all loaded Python modules.  All
timers registered by a module are **automatically cancelled** when that module
is unloaded.

#### Hook data fields

The `data` object passed to `@ophion.hook` handlers exposes these attributes
(accessing a missing attribute returns `None` rather than raising):

| Field | Hooks | Description |
|-------|-------|-------------|
| `data.client` | most hooks | Client that triggered the hook |
| `data.target` | `doing_whois` | Secondary client |
| `data.chptr` | `channel_join`, `channel_part` | Channel involved |
| `data.source_p` | `privmsg_*`, `notice_*` | Message sender |
| `data.target_p` | `privmsg_user` | Message target |
| `data.text` | `privmsg_*`, `notice_*` | Message text |
| `data.account_name` | `account_login` | Services account name |
| `data.approved` | several | Set to `0` to block the action |

### Building with Python support

Python support is auto-detected.  If `python3` dev headers are found at
configure time, `pymod.c` is compiled and linked automatically:

```sh
meson setup build                        # auto-detect (default)
meson setup build -Dpython=enabled       # require Python; fail if absent
meson setup build -Dpython=disabled      # omit Python unconditionally
```

The `ophion` Python package (`python/ophion/__init__.py`) is installed to
`{prefix}/modules/python/ophion/` and prepended to `sys.path` at startup.

A working example module is provided at `python_modules/m_example.py`.

---

## Building

### Prerequisites

Ophion requires the following tools and libraries at build time:

| Dependency | Minimum version | Purpose |
|------------|-----------------|---------|
| [Meson](https://mesonbuild.com/) | 0.60 | Build system |
| [Ninja](https://ninja-build.org/) | 1.8 | Build executor |
| GCC or Clang | GCC 9 / Clang 10 | C compiler (C11 required; `gnu11` enforced by build) |
| [wolfSSL](https://www.wolfssl.com/) | 5.x | TLS + SASL crypto (plain build; no extra configure flags required) |
| SQLite3 | 3.35 | Services database |
| Python 3.8+ | — | Setup wizard (`ophion-setup`) |

**Debian/Ubuntu:**

```sh
apt-get install build-essential meson ninja-build \
    libwolfssl-dev libsqlite3-dev python3
```

**Fedora/RHEL:**

```sh
dnf install gcc meson ninja-build \
    wolfssl-devel sqlite-devel python3
```

**Arch Linux:**

```sh
pacman -S base-devel meson ninja wolfssl sqlite python
```

**Alpine Linux:**

```sh
apk add build-base meson ninja wolfssl-dev sqlite-dev python3
```

**macOS (Homebrew):**

```sh
brew install meson ninja wolfssl sqlite python3
```

### Build Steps

```sh
# 1. Configure
meson setup build

# 2. Compile
ninja -C build

# 3. Install (default prefix: /usr/local — requires root/sudo)
ninja -C build install

# 4. Install to a home directory (no root needed — recommended for development)
meson setup build --prefix=$HOME/ircd
ninja -C build install

# 5. Install to a custom prefix
meson setup build --prefix=/opt/ophion
ninja -C build install
```

After installation the following layout is created under the prefix:

```
bin/
  ophion                — ircd binary
  ophion-setup          — interactive setup and configuration tool
  ophion-mkdhparam      — DH parameter generator (RFC 3526 FFDHE groups)
  ophion-mkfingerprint  — SPKI certificate fingerprint tool
  mkpasswd              — password hash helper (SHA-512 crypt)
  discordd              — Discord Gateway bridge daemon (Python)
etc/
  ircd.conf          — main server configuration
  ban.db             — persistent ban storage (K/D/X-lines, RESVs, GAGs)
  services.db        — built-in services database (NickServ/ChanServ/…)
  tls/               — default TLS certificate directory
lib/
  ophion/modules/    — loadable modules (.so)
  ophion/extensions/ — optional extension modules (.so)
logs/                — default log directory
```

### Build Options

Pass `-D<option>=<value>` to `meson setup`:

| Option | Default | Description |
|--------|---------|-------------|
| `prefix` | `/usr/local` | Installation root |
| `sysconfdir` | `$prefix/etc` | Config file location |
| `localstatedir` | `$prefix` | Writable runtime data |
| `io-uring` | `auto` | Enable io_uring async I/O backend (requires liburing; `auto`/`enabled`/`disabled`) |
| `python` | `auto` | Enable Python 3 module support (requires Python 3 dev headers; `auto`/`enabled`/`disabled`) |
| `nicklen` | `32` | Maximum nickname length (sets `MAXNICKLEN` ISUPPORT token) |
| `topiclen` | `390` | Maximum topic length (sets `TOPICLEN` ISUPPORT token) |
| `whowas-history-length` | `15000` | Maximum WHOWAS history entries |
| `b_ndebug` | `false` | Disable debug assertions |
| `b_lto` | `true` | Link-time optimisation (on by default; pass `false` for faster debug builds) |
| `b_pie` | `true` | Position-independent executable (on by default) |

Example:

```sh
meson setup build --prefix=/opt/ophion -Db_ndebug=true
# Longer nicks and a larger WHOWAS ring:
meson setup build --prefix=/opt/ophion -Dnicklen=50 -Dwhowas-history-length=30000
```

### Running Without Installing

```sh
ninja -C build
# Launch directly from the build tree:
./build/ircd/ophion -configfile ircd/ircd.conf.example
```

---

## Configuration Tool

**Start here:** run `python3 setup.py` from the repository root.  It covers
the full setup lifecycle — from first-time configuration to managing an
existing installation.  After installing, `ophion-setup` (installed to
`bin/ophion-setup`) is also available and delegates to the same tool.

### Running the Tool

```sh
# First-time setup wizard (from the repository root)
python3 setup.py

# Manage an existing installation
python3 setup.py --manage

# After install, you can also use the installed binary:
ophion-setup
ophion-setup --manage
```

When run from the installed location, `ophion-setup` automatically uses the
installation's `etc/` and `logs/` directories as defaults.  Pass `--config`
to override.

### First-Time Wizard

On first run (or with `--new`), the wizard asks a series of guided questions
and writes a complete `ircd.conf`:

```
$ ophion-setup

  ============================================================
  Ophion IRC Server — Setup Wizard
  ============================================================

  Mode: [simple | intermediate | advanced]
```

| Wizard mode | What it covers |
|-------------|----------------|
| `simple` | Server name, network, admin info, one port (6667), one oper |
| `intermediate` | + TLS listener, flood limits, server linking |
| `advanced` | Full: privsets, certfp opers, Let's Encrypt, services tuning |

The wizard covers these sections in order:

1. **Install prefix** — defaults to `~/ircd` (no root needed); `/usr/local` for system-wide; or a custom path
2. **General settings** — server name, description, network name, admin contact
3. **Ports** — plain (6667), TLS (6697), WebSocket listeners
4. **Flood controls** — KICK, MODE, PROP counts and time windows
5. **Operators** — at least one oper block; supports SHA-512 password or certfp
6. **Server links** — optional connect blocks for multi-server networks
7. **Services** — nick/channel registration, memos, vhosts (see below)
8. **TLS** — self-signed certificate generation or Let's Encrypt integration
9. **Keep-alive** — optional cron job to auto-restart Ophion if it dies

### Interactive Management Menu

Re-run with `--manage` to enter the management menu at any time:

```
  1) Edit general settings
  2) Manage ports (add/remove listeners)
  3) Configure flood controls
  4) Manage operators (add/remove oper blocks)
  5) Manage server links (connect blocks)
  6) Configure TLS/SSL
  7) Configure keep-alive (cron)
  8) Configure services (nick/channel registration)
  9) Save & exit
```

### Services Configuration

The `services {}` block enables the built-in services layer (NickServ,
ChanServ, MemoServ, and VHost management).  The wizard prompts for:

| Setting | Default | Description |
|---------|---------|-------------|
| `enabled` | `yes` | Enable or disable services entirely |
| `hub` | `no` | Set to `yes` on hub servers that relay SVCSSYNC bursts |
| `db_path` | `$etc/services.db` | Path to the SQLite3 services database |
| `nick_expire_days` | `30` | Days before an unvisited nick registration expires (0 = never) |
| `chan_expire_days` | `60` | Days before an unused channel registration expires (0 = never) |
| `enforce_delay_secs` | `30` | Grace period (seconds) before a nick is force-renamed after login conflict |
| `maxnicks` | `10` | Maximum grouped nicks per account |
| `maxmemos` | `20` | Maximum stored memos per account |
| `registration_open` | `yes` | Allow new user registrations (set `no` to freeze signups) |

The resulting block in `ircd.conf`:

```
services {
    enabled             = yes;
    hub                 = no;
    db_path             = "/usr/local/etc/services.db";
    nick_expire_days    = 30;
    chan_expire_days    = 60;
    enforce_delay_secs  = 30;
    maxnicks            = 10;
    maxmemos            = 20;
    registration_open   = yes;
};
```

### Feature Summary

| Feature | Description |
|---------|-------------|
| **Server info** | Name, description, network, admin contacts |
| **Listen ports** | Add/remove plain, TLS, and WebSocket listeners |
| **Flood limits** | KICK/MODE/PROP flood counts and window sizes |
| **Operators** | Add, remove, list operators; SHA-512 password or certfp |
| **Server links** | Add, remove, list connect blocks; cleartext, encrypted, or certfp-only auth |
| **Services** | Full services block configuration via guided prompts |
| **TLS / SSL** | Self-signed certificate or Let's Encrypt (certbot auto-installed on apt/dnf/pacman/apk/zypper/brew/pkg) |
| **Keep-alive** | Cron job that restarts Ophion if it is not running |
| **Password hashing** | SHA-512 crypt computed in-process; no external tools required |
| **CertFP fingerprint** | Computes SPKI-SHA512 fingerprint of a PEM certificate for oper/connect blocks; all five certfp methods supported |

---

## Source Tree

### Root-level files

| File | Description |
|------|-------------|
| `meson.build` | Top-level Meson build definition |
| `meson_options.txt` | User-configurable build options (`-Doption=value`) |
| `README.md` | This file |
| `NEWS.md` | Changelog and release notes |
| `LICENSE` | GPL-2.0-or-later license text and copyright notices |
| `CREDITS` | Author and contributor credits |
| `CODE_OF_CONDUCT.md` | Community conduct guidelines |
| `.gitignore` | Ignored files (build trees, editor temps, logs, runtime files) |
| `.mailmap` | Git author name/email normalization |

### Directories

```
build_test/       Test server configuration (tracked)
  etc/ircd.conf     Minimal ircd.conf used by tests/test_bans_db.py
discordd/         Discord Gateway bridge daemon (Python; requires websockets + aiohttp)
doc/              Documentation
  features/         IRCv3 and IRCX feature references
  oper-guide/       Sphinx/RST operator guide (build with: make html)
  technical/        Architecture and protocol internals
    bans-db.md        In-process ban persistence (bans_db.c) full reference
    services.txt      Built-in services layer architecture and API
    ts6-protocol.txt  TS6 server-to-server protocol
    msgpack-framing.txt  MessagePack binary framing
    … (see doc/technical/index.txt for the full list)
  index.txt         Top-level doc directory index
  reference.conf    Complete ircd.conf directive reference
  modes.txt         User, channel, and snomask mode reference
discordd/         Discord Gateway bridge daemon (Python; requires websockets + aiohttp)
extensions/       Optional loadable extension modules
help/             Online help text served by the HELP command
  opers/            Oper-specific topics
  users/            User-visible topics
include/          Public C headers for the ircd core
  bans_db.h         In-process ban persistence API
  services.h        Built-in services public structs and radixtree exports
  services_db.h     Services SQLite persistence API
  … (all other ircd headers)
ircd/             ircd core C sources (~80 files)
  res.c             Self-contained async DNS resolver (replaces res.c + reslib.c BSD heritage)
  bans_db.c         In-process SQLite ban storage (replaces bandb subprocess)
  services_db.c     In-process SQLite services storage
  services_core.c   NickServ/ChanServ/MemoServ/HostServ in-memory engine
  pymod.c           CPython embedding bridge (compiled only when HAVE_PYTHON3 is set)
  ircd.c            Main entry point, startup, path setup
  client.c          IRC client state machine
  channel.c         Channel management
  conf_parser.c     ircd.conf parser
  … (all other source files)
libop/            Shared utility library
                    Event loop, I/O multiplexing, hash tables, radixtrees,
                    memory allocator, crypto primitives
modules/          Loadable modules (~127 modules)
  core/             Mandatory modules (JOIN, KICK, NICK, MODE, BAN, …)
  m_ircx_*.c        IRCX protocol modules (PROP, ACCESS, AUTH, CREATE, …)
  … (all other command and feature modules)
python/           Python bridge package (installed to modules/python/)
  ophion/
    __init__.py     Python module API: @command/@hook decorators, Client/Channel proxies
python_modules/   Example and user-contributed Python modules
  m_example.py     Demonstrates PYPING/PYINFO commands and join/exit hooks
ssld/             TLS offload helper daemon
tests/            Test suites
  test_bans_db.py   42-section stress test for in-process ban persistence
  test_services.py  Services layer integration tests
  test_s2s_link.py  Server-to-server link tests
  test_ircx.py      IRCX protocol tests
  test_stress.py    Comprehensive 155-section stress test covering
                    all major subsystems including §24 PROXY v2,
                    §25 SVCPAUSE/SVCRESUME, and §28 GeoIP subsystem
  … (other integration and unit tests)
tools/            Developer and admin tools
  setup.py          Interactive setup and configuration wizard (ophion-setup)
  mkpasswd.c        SHA-512 crypt password hash utility
  mkfingerprint.c   TLS certificate fingerprint utility (all methods; default spki_sha512)
  smoketest.sh      End-to-end smoke test (builds from tarball, runs ircd)
wsockd/           WebSocket upgrade helper daemon
```

---

## Documentation

Detailed operator and user documentation is available in `doc/oper-guide/`.

See `doc/modes.txt` for a quick reference of all modes including IRCX modes.
See `doc/reference.conf` for a comprehensive configuration reference.
See `doc/technical/bans-db.md` for the ban persistence architecture reference.
