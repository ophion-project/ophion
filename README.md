# Ophion

Ophion is an IRC server for communities and teams, forked from charybdis.

**Connect:** `eshmaki.me` — port `6667` (plain) or SSL — channel `#root`

---

## Feature Overview

- **IRCv3** — broad capability set (see below)
- **IRCX** — patent-unencumbered parts of draft-pfenning-irc-extensions-04
- **Built-in services** — NickServ, ChanServ, MemoServ, HostServ, OperServ; no external daemon needed; SQLite-backed
- **Built-in spam filter** (`m_spamfilter`) — scored multi-rule matching (glob + POSIX ERE), four action levels, live management via `SPAMFILTER` without REHASH
- **Self-contained async DNS** — forward-confirmed reverse DNS, DNS over TLS (`secure_dns = yes`), DNSBL with per-zone actions, `iplist{}` CIDR blocklists
- **Python 3 module bridge** — IRC modules written in Python using the same decorator API as C `.so` modules
- **Discord bridge** (`discordd`) — bidirectional Discord ↔ IRC gateway
- **Automatic SID generation** — zero-config server linking; SVSSID collision negotiation
- **Server-link transport upgrades** — zstd compression and MessagePack binary framing
- **WebSocket transport** — `wsockd` subprocess for browser clients
- **Per-operation flood controls** — KICK, MODE, PROP; per-channel overrides via PROP keys
- **PROXY protocol v2** — deploy behind AWS NLB, HAProxy, etc.
- **Per-listener TLS/SNI** — distinct certificate and server identity per `listen{}` block
- **Ban persistence** — K/D/X-lines, RESVs, GAGs stored in SQLite; survive restarts
- **Interactive setup tool** — `setup.py` edits `ircd.conf` without destroying formatting
- Dotless server names, built-in reserved name list, automatic nick collision rename on server link

---

## Building

### Prerequisites

**Required:**

| Dependency | Min version | Purpose |
|------------|-------------|---------|
| Meson | 0.60 | Build system |
| Ninja | 1.8 | Build executor |
| GCC or Clang | GCC 9 / Clang 10 | C11 compiler |
| flex | — | Config file lexer |
| bison | — | Config file parser |
| wolfSSL | 5.x | TLS + SASL crypto — see note below |
| SQLite3 | 3.35 | Services and ban databases |

**Optional:**

| Dependency | Build flag | Enables |
|------------|------------|---------|
| Python 3.8+ | `-Dpython=enabled` | Python module bridge; setup wizard |
| PCRE2 (`libpcre2-8`) | `-Dfilter=enabled` | PCRE2 regex spam filter (`extensions/filter.so`) |
| libzstd | auto | zstd server-link compression (`STARTCOMPRESS`) |
| libmaxminddb | `-Dgeoip=enabled` | GeoIP country/city/ASN lookups |
| liburing | `-Dio-uring=enabled` | io_uring async I/O backend |

> **wolfSSL build note:** wolfSSL must be built with `--enable-opensslall` (or at minimum `--enable-opensslextra`). Since wolfSSL 5.8.0, `--enable-opensslall` and `--enable-opensslcoexist` are mutually exclusive — distro packages that use coexist-only mode (e.g. Arch `wolfssl ≥ 5.8.4`) will not work. Rebuild from source if needed:
> ```sh
> ./configure --enable-opensslall --enable-keygen --prefix=/usr
> make && sudo make install
> ```

```sh
# Debian/Ubuntu
apt-get install build-essential meson ninja-build flex bison \
    libwolfssl-dev libsqlite3-dev python3 \
    libpcre2-dev libzstd-dev libmaxminddb-dev liburing-dev

# Fedora/RHEL
dnf install gcc meson ninja-build flex bison \
    wolfssl-devel sqlite-devel python3 \
    pcre2-devel libzstd-devel libmaxminddb-devel liburing-devel

# Arch Linux
pacman -S base-devel meson ninja flex bison wolfssl sqlite python \
    pcre2 zstd libmaxminddb liburing

# Alpine Linux
apk add build-base meson ninja flex bison wolfssl-dev sqlite-dev python3 \
    pcre2-dev zstd-dev libmaxminddb-dev liburing-dev

# macOS (Homebrew)
brew install meson ninja flex bison wolfssl sqlite python3 zstd libmaxminddb
```

### Build and Install

```sh
meson setup build
ninja -C build
ninja -C build install          # default prefix: /usr/local

# Home directory (no root needed)
meson setup build --prefix=$HOME/ircd && ninja -C build install

# Run without installing
./build/ircd/ophion -configfile ircd/ircd.conf.example
```

### Build Options

| Option | Default | Description |
|--------|---------|-------------|
| `filter` | `auto` | PCRE2 regex spam filter extension (requires libpcre2-8) |
| `io-uring` | `auto` | io_uring async I/O (requires liburing) |
| `python` | `auto` | Python 3 module bridge |
| `geoip` | `auto` | GeoIP lookups via libmaxminddb |
| `discord` | `auto` | Discord bridge daemon |
| `newsd` | `auto` | News bot daemon (requires Python) |
| `nicklen` | `32` | Max nickname length (9–64) |
| `topiclen` | `390` | Max topic length (80–1024) |
| `whowas-history-length` | `15000` | WHOWAS ring size |
| `b_lto` | `false` | Link-time optimisation (enable for production) |

```sh
meson setup build --prefix=/opt/ophion -Db_ndebug=true -Db_lto=true
```

### Installed Layout

```
bin/
  ophion                — ircd binary
  ophion-setup          — interactive configuration tool
  ophion-mkdhparam      — DH parameter generator (RFC 3526 FFDHE groups)
  ophion-mkfingerprint  — SPKI certificate fingerprint tool
  mkpasswd              — SHA-512 password hash helper
  discordd              — Discord bridge daemon
  newsd                 — News bot daemon (optional)
etc/
  ircd.conf             — server configuration
  newsd.conf.example    — news bot configuration template
  ban.db                — persistent bans (K/D/X-lines, RESVs, GAGs)
  services.db           — services database
  tls/                  — TLS certificates
lib/ophion/modules/     — loadable modules (.so)
lib/ophion/extensions/  — optional extensions (.so)
logs/                   — log directory
```

---

## Quick Configuration

**Start here:** `python3 setup.py` — interactive wizard covering server info, listeners, TLS, opers, server links, and IRCX modules. It edits `ircd.conf` without destroying comments.

```sh
python3 setup.py              # first-time setup
python3 setup.py --manage     # manage existing config
python3 setup.py --mode advanced   # all options
```

---

## IRCv3 Support

### Client Capabilities

| Capability | Description |
|------------|-------------|
| `account-notify` | Account change notifications |
| `account-tag` | Account name as message tag |
| `away-notify` | Away status notifications |
| `batch` | Grouped message batches |
| `cap-notify` | Capability change notifications |
| `chghost` | Hostname/username change notifications |
| `draft/chathistory` | Message history retrieval |
| `draft/event-playback` | Event playback in history batches |
| `draft/multiline` | Multi-line message batches |
| `draft/read-marker` | Read position sync across sessions |
| `draft/typing` | Typing indicators |
| `echo-message` | Echo sent messages back to sender |
| `extended-join` | Account and realname in JOIN |
| `invite-notify` | Channel invite notifications |
| `labeled-response` | Associate responses to commands |
| `message-tags` | Message tags + TAGMSG command |
| `msgid` | Unique message IDs on PRIVMSG/NOTICE |
| `multi-prefix` | All prefix modes in NAMES/WHO |
| `ophion/prop-notify` | PROP key change notifications |
| `sasl` | SASL authentication |
| `server-time` | Server timestamp on messages |
| `setname` | Change realname |
| `standard-replies` | Standardised error/warn/note replies |
| `sts` | Strict Transport Security |
| `tls` | STARTTLS |
| `userhost-in-names` | Full user@host in NAMES |

### CHATHISTORY Subcommands

```
LATEST <target> * <limit>
LATEST <target> timestamp=<ts> <limit>
BEFORE <target> timestamp=<ts> <limit>
AFTER  <target> timestamp=<ts> <limit>
AROUND <target> timestamp=<ts> <limit>
BETWEEN <target> timestamp=<ts1> timestamp=<ts2> <limit>
TARGETS timestamp=<ts1> timestamp=<ts2> <limit>
```

Delivered in a `batch` of type `chathistory`. Server advertises `CHATHISTORY=100`.

---

## Oper Authentication

Operators authenticate via SASL **during connection registration** (before 001 Welcome). The traditional `OPER` command is a stub.

| Method | Usage |
|--------|-------|
| SASL PLAIN | `AUTHENTICATE PLAIN` → base64(`\0<blockname>\0<password>`) |
| SASL EXTERNAL | `AUTHENTICATE EXTERNAL` → `AUTHENTICATE =` (TLS cert required) |
| IRCX AUTH | `AUTH PLAIN I :<base64>` or `AUTH EXTERNAL I` (no `CAP REQ :sasl` needed) |

```
# ircd.conf — password-based oper
operator "godoper" {
    user = "*@127.0.0.1";
    password = "$6$...";   # ophion-mkpasswd -m sha512
    flags = encrypted;
    snomask = "+Zbfkrsuy";
    privset = "admin";
};

# Certificate-only oper
operator "certoper" {
    fingerprint = "spki_sha512:deadbeef...128hexchars...";
    flags = certfp_only;
    privset = "admin";
};
```

Get your SPKI-SHA512 fingerprint (survives certificate renewal):

```sh
ophion-mkfingerprint spki_sha512 client.crt
```

### Privilege Reference

| Privilege | Purpose |
|-----------|---------|
| `oper:info` | Stats access, `/privs`, `/testline`, `/testgecos` |
| `oper:admin` | Load/unload modules, CHGHOST, GRANT, admin commands; sets `+a` on oper-up |
| `oper:kill` | Kill users on this server |
| `oper:kill_global` | Kill users on any server |
| `oper:ban` | K/D/X-lines, RESVs, and all UN\* removals |
| `oper:ban_global` | Remote ban management (requires `shared{}`) |
| `oper:routing` | Remote SQUIT/CONNECT |
| `oper:server` | REHASH, DIE, and RESTART |
| `oper:notice` | OPERWALL, WALLOPS, and masked NOTICE/PRIVMSG |
| `oper:spy` | See through `+s` channels and invisible users |
| `oper:cmodes` | Set `+L` (limit propagation) and `+P` (permanent) |
| `oper:extendchans` | Temporarily raise a user's channel count limit |
| `auspex` | All visibility: see hidden opers, real hostnames, others' modes, full WHOIS |
| `mode:god` | Enable `+G` (god mode) and `+M` operpeace immunity |
| `mode:auto_op` | Auto-join with `+o` |
| `mode:auto_admin` | Auto-join with `+q` (overrides auto_op) |
| `mode:override` | Enable `+p` (override channel restrictions) |
| `mode:anonkill` | Enable `+K` (KILL shows `SYSTEM` instead of nick) |
| `snomask:nick_changes` | Server notices for nick changes |

**Hiding oper/admin status** is a runtime umode, not a privset flag:
- `/mode nick +H` — hide oper and admin status (any oper; auto-cleared on deoper)
- `/mode nick -a` — hide only the admin badge without fully hiding oper status

### God Mode (`+G`)

`mode:god` enables umode `+G`. While active, the oper joins any channel ignoring bans/keys/limits, changes any channel mode, kicks any user, sends to `+m`/`+n` channels, and auto-joins with +q. All actions logged to opers.

---

## User Modes

| Mode | Name | Oper-only | Description |
|------|------|-----------|-------------|
| `+i` | Invisible | No | Hidden from NAMES/WHO unless sharing a channel |
| `+w` | Wallop | No | Receive WALLOPS |
| `+g` | Callerid strict | No | Block messages not on ACCEPT list |
| `+B` | Callerid relaxed | No | Block messages from non-shared-channel non-accepted users |
| `+R` | Regonly | No | Block messages from unregistered users |
| `+C` | No-CTCP | No | Block CTCP requests (except ACTION) |
| `+D` | Deaf | No | Ignore all channel messages |
| `+Q` | Noforward | No | Unaffected by channel forwarding (`+f`) |
| `+Z` | SSL | No | Connected via TLS (auto-set) |
| `+z` | GAG | Yes | Silenced globally (IRCX) |
| `+G` | God mode | Yes | Oper channel immunity |
| `+K` | Anon-kill | Yes | KILL notices show `SYSTEM` |
| `+a` | Admin | Yes | Admin badge in WHOIS |
| `+l` | Locops | Yes | Receive LOCOPS |
| `+s` | Servnotice | Yes | Receive server notices |
| `+p` | Override | Yes | Override channel restrictions |
| `+S` | Service | Yes | Marks client as a network service |

---

## IRCX Protocol

### Commands

| Command | Description |
|---------|-------------|
| `AUTH` | IRCX authentication |
| `CREATE` | Create channel (fails if it already exists) |
| `LISTX` | Extended channel listing with filters |
| `MODEX` | Query/set channel modes by IRCX name |
| `PROP` | Key-value properties on channels, users, accounts |
| `WHISPER` | Private message to a specific channel member |
| `ACCESS` | Channel access list (OWNER/HOST/VOICE/DENY/GRANT); persists to services DB |
| `EVENT` | Oper event subscriptions (CHANNEL/MEMBER/USER/SERVER/OPERSPY) |
| `GAG` | Toggle GAG on a user (oper-only) |
| `OPFORCE` | Unified oper channel force: JOIN/OP/KICK/MODE |

### Channel Modes

| Mode | Name | Description |
|------|------|-------------|
| `+a` | AUTHONLY | Services-identified users only |
| `+d` | CLONEABLE | Creates numbered clones when full |
| `+E` | CLONE | Marks channel as a clone |
| `+f` | NOFORMAT | Raw text only |
| `+h` | HIDDEN | Not in LIST but queryable by name |
| `+u` | KNOCK | KNOCK notifications to ops/owners |
| `+w` | NOWHISPER | Disables WHISPER |
| `+x` | AUDITORIUM | Only operators visible; JOIN/PART hidden for non-ops |
| `+z` | SERVICE | Service monitoring channel (oper-only) |

Channel visibility levels are mutually exclusive: PUBLIC (none), PRIVATE (`+p`), HIDDEN (`+h`), SECRET (`+s`).

### PROP System

```
PROP #chan              — list all properties
PROP #chan key          — get one property
PROP #chan key*         — wildcard get
PROP #chan key :value   — set (chanop+)
PROP #chan key :        — delete
```

Built-in channel properties: `OID`, `NAME`, `CREATION`, `TOPIC`, `MEMBERCOUNT`, `MEMBERKEY`, `MEMBERLIMIT`, `PICS`, `LAG`, `CLIENT`, `OWNERKEY`, `OPKEY`

User profile properties: `URL`, `GENDER`, `PICTURE`, `LOCATION`, `BIO`, `REALNAME`, `EMAIL`

### LISTX Filters

```
LISTX >5,TOPICONLY,#dev*
```

Filters: `>N`/`<N` (member count), `C>N`/`C<N` (age), `T>N`/`T<N` (topic age), `TOPICONLY`, `#pattern` (glob).

---

## Flood Controls

```
# ircd.conf general{}
kick_flood_count = 5;    kick_flood_time  = 15;
mode_flood_count = 10;   mode_flood_time  = 30;
prop_flood_count = 10;   prop_flood_time  = 30;
```

Per-channel overrides (chanop, stricter only):

```
PROP #chan SET KICKFLOOD 3/10
PROP #chan SET MODEFLOOD 5/60
```

Exempt: `mode:god` always; general opers when `no_oper_flood = yes`.

---

## Built-in Services

NickServ, ChanServ, MemoServ, HostServ, OperServ — no external daemon.

```
services {
    enabled             = yes;
    hub                 = yes;
    db_path             = "/usr/local/etc/services.db";
    nick_expire_days    = 30;
    chan_expire_days    = 60;
    enforce_delay_secs  = 30;
    maxnicks            = 10;
    maxmemos            = 20;
    registration_open   = yes;
};
```

Runtime pause (survives REHASH; requires `oper:info`):

```
SVCPAUSE [GLOBAL]    — suspend enforcement
SVCRESUME [GLOBAL]   — resume enforcement
```

---

## News Bot (newsd)

`newsd` is a standalone async IRC bot that delivers news headlines from 35+ RSS sources to channels on demand or on a timer.  It connects as a regular IRC client and can optionally oper-up for flood immunity and kick protection.

### Quick start

```sh
# Install (built automatically when Python is available)
meson setup build -Dnewsd=enabled && ninja -C build install

# Or run directly from the source tree
python3 newsd/newsd.py /etc/ophion/newsd.conf

# Optional: install feedparser for more reliable RSS parsing
pip3 install feedparser
```

Copy `doc/newsd.conf.example` to `/etc/ophion/newsd.conf` and set at minimum `host`, `nick`, and `autojoin`.

### Commands (in channel or PM)

| Command | Description |
|---------|-------------|
| `!news [topic] [leaning] [source]` | Fetch headlines; all arguments optional |
| `!sources [topic\|leaning]` | List available source keys |
| `!newshelp` | Show command usage |
| `!newsjoin #channel` | Make bot join a channel (oper nicks only) |
| `!newsleave #channel` | Make bot leave a channel (oper nicks only) |

**Topics:** `world` (default), `us`, `politics`, `tech`, `science`, `business`, `finance`, `sports`, `health`, `environment`, `climate`, `entertainment`, `uk`, `europe`

**Leanings:** `left`, `center-left`, `center`, `center-right`, `right`, `libertarian`, `liberal`, `conservative`, `neutral`

**Examples:**

```
!news                     → 5 world headlines (default)
!news tech                → TechCrunch, Ars Technica, Wired, …
!news politics left       → NPR, Guardian, The Intercept
!news us right            → Fox News, NY Post
!news bbc                 → BBC only
!sources environment      → list environment-topic sources
```

### Oper integration (recommended)

Create a minimal privset and operator block in `ircd.conf`:

```
privset "service" {
    privs = oper:info;
};

operator "newsbot" {
    user     = "newsbot@127.0.0.1";
    password = "secret-oper-password";
    privset  = "service";
};
```

Then set `oper_name` and `oper_pass` in `newsd.conf`.  Oper status grants flood-limit immunity and prevents the bot from being kicked permanently.

### Key configuration options

| Option | Default | Description |
|--------|---------|-------------|
| `host` | `127.0.0.1` | IRC server address |
| `port` | `6667` | IRC server port |
| `ssl` | `false` | Use TLS |
| `nick` | `NewsBot` | Bot nickname |
| `autojoin` | `["#news"]` | Channels to join on startup |
| `max_headlines` | `5` | Headlines per `!news` command |
| `auto_post_interval` | `0` | Seconds between auto-posts (0 = disabled) |
| `cache_ttl` | `300` | Feed cache lifetime in seconds |
| `command_prefix` | `!` | Command trigger character |

See `doc/newsd.conf.example` for the full option reference.

---

## Server Linking

Automatic SID generation: if no `sid =` is set, a SID is derived from the server name via FNV-1a. On collision the hub assigns a free SID via `SVSSID` and the leaf reconnects automatically.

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

Transport upgrades (negotiated after handshake; mutually exclusive):

| Capability | Command | Description |
|------------|---------|-------------|
| `ZSTD` | `STARTCOMPRESS` | zstd stream compression (requires libzstd) |
| `MSGPACK` | `STARTMSGPACK` | MessagePack binary framing (always compiled) |

Dotless server names (`leaf01`, `ircxserver01`) are fully supported. Built-in reserved names that cannot be used as server names or nicks: `system`, `server`, `services`, `global`, `localhost`, `ircd`.

---

## TLS / SNI per Listener

```
listen {
    port       = 6697;
    ssl        = yes;
    ssl_cert   = "/etc/letsencrypt/live/irc.example.com/fullchain.pem";
    ssl_key    = "/etc/letsencrypt/live/irc.example.com/privkey.pem";
    sni_name   = "irc.example.com";   /* IRC identity shown in 002/004/312/375 */
    motd_file  = "/etc/ircd/motd-irc.txt";   /* optional per-listener MOTD */
};
```

---

## PROXY Protocol v2

```
listen {
    port  = 6667;
    proxy = yes;
};

proxy_trusted {
    ip = "10.0.0.0/8";
    ip = "192.168.1.100/32";
};
```

Connections from IPs not in `proxy_trusted` on a `proxy = yes` listener are silently dropped. PROXY header is consumed before TLS handoff, so `certfp` works end-to-end.

| Platform | Notes |
|----------|-------|
| AWS Network Load Balancer | Enable "PROXY Protocol v2" on target group |
| HAProxy | `send-proxy-v2` on `server` lines |
| nginx | PROXY v1 only; not supported |

---

## Ban Persistence

K-lines, D-lines, X-lines, RESVs, and GAGs are stored in `etc/ban.db` (SQLite WAL) and reloaded automatically on startup and REHASH. No external `bandb` process.

```
general {
    use_propagated_bans = no;   /* required for single-server deployments */
};
```

---

## Python Module Bridge

Drop a `.py` file in `{prefix}/modules/python/` and load it like a C module:

```
/modload m_example.py
/modunload m_example.py
```

```python
import ophion
from ophion import me, log

version     = "1.0"
description = "Example module"

def modinit():
    log(f"loaded on {me.name}")
    return True

def moddeinit():
    pass

@ophion.command("HELLO", handlers=["user", "oper"], min_params=0)
def cmd_hello(client, source, parc, parv):
    client.notice(f"Hello from {me.name}!")

@ophion.hook("channel_join")
def on_join(data):
    log(f"{data.client.name} joined {data.chptr.name}")

@ophion.timer(interval=300, name="heartbeat")
def heartbeat():
    log("heartbeat")
```

### API Quick Reference

**Lookups:** `find_client(nick)`, `find_named_client(name)`, `find_channel(name)`

**Send:** `sendto_one(client, text)`, `sendto_channel(channel, text)`, `snote(msg)`, `log(msg)`

**Client properties:** `name`, `host`, `sockhost`, `username`, `info`, `id`, `suser`, `is_oper`, `is_person`, `is_local`

**Client methods:** `send(text)`, `notice(text)`, `numeric(num, *args)`, `set_suser(account)`, `set_vhost(host)`, `disconnect(reason)`

**Channel:** `name`, `topic`, `member_count`, `send(text)`, `set_topic(text, setter=None)`

**Timers:** `@ophion.timer(interval, name)`, `schedule(name, fn, interval)`, `schedule_once(name, fn, delay)`, `cancel_timer(name)` — up to 64 active timers; auto-cancelled on module unload

**Hook data fields:** `client`, `chptr`, `source_p`, `target_p`, `target`, `text`, `account_name`, `approved`

---

## License

GPL-2.0-or-later. Forked from charybdis (ircd-ratbox lineage). See `LICENSE` and `doc/credits-past.txt`.
