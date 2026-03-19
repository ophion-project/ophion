# Ophion

Ophion is an IRC server for communities and teams, forked from charybdis.

**Connect:** `eshmaki.me` — port `6667` (plain) or SSL — channel `#root`

---

## Contents

- [Feature Overview](#feature-overview)
- [Building](#building)
  - [Dependencies](#dependencies)
  - [Linux](#linux)
  - [macOS](#macos-homebrew)
  - [FreeBSD](#freebsd)
  - [Windows (MSVC)](#windows-msvc)
  - [Build and Install](#build-and-install)
  - [Build Options](#build-options)
  - [Installed Layout](#installed-layout)
  - [Troubleshooting](#troubleshooting)
- [Quick Configuration](#quick-configuration)
- [IRCv3 Support](#ircv3-support)
- [Oper Authentication](#oper-authentication)
- [User Modes](#user-modes)
- [IRCX Protocol](#ircx-protocol)
- [Flood Controls](#flood-controls)
- [Built-in Services](#built-in-services)
- [News Bot (m_news)](#news-bot-m_news)
- [Server Linking](#server-linking)
- [TLS / SNI per Listener](#tls--sni-per-listener)
- [PROXY Protocol v2](#proxy-protocol-v2)
- [Ban Persistence](#ban-persistence)
- [Python Module Bridge](#python-module-bridge)
- [License](#license)

---

## Feature Overview

- **IRCv3** — broad capability set (see below)
- **IRCX** — patent-unencumbered parts of draft-pfenning-irc-extensions-04; EVENT system routes all server notices (CHANNEL/MEMBER/USER/SERVER/OPERSPY/OPERWALL/SNOMASK) through a unified subscription API
- **Built-in services** — NickServ, ChanServ, MemoServ, HostServ, OperServ; no external daemon needed; SQLite-backed
- **Built-in spam filter** (`m_spamfilter`) — scored multi-rule matching (glob + POSIX ERE), four action levels, live management via `SPAMFILTER` without REHASH
- **Self-contained async DNS** — forward-confirmed reverse DNS, DNS over TLS (`secure_dns = yes`), DNSBL with per-zone actions, `iplist{}` CIDR blocklists
- **Python 3 module bridge** — IRC modules written in Python using the same decorator API as C `.so` modules; full access to client/channel manipulation, kick/invite, pseudo-clients, timers, and hook filtering
- **Discord bridge** (`discordd`) — bidirectional Discord ↔ IRC gateway
- **Automatic SID generation** — zero-config server linking; SVSSID collision negotiation
- **Server-link transport upgrades** — zstd compression and MessagePack binary framing
- **WebSocket transport** — `wsockd` subprocess for browser clients
- **Per-operation flood controls** — KICK, MODE, PROP; per-channel overrides via PROP keys
- **PROXY protocol v2** — deploy behind AWS NLB, HAProxy, etc.
- **Per-listener TLS/SNI** — distinct certificate and server identity per `listen{}` block
- **Ban persistence** — K/D/X-lines, RESVs, GAGs stored in SQLite; survive restarts
- **Interactive setup tool** — `setup.py` v2.1 — first-time wizard, management menus, build/test runner; rich colour UI with progress bar, `--version`, `--checkconf`, certfp operator and server-link details
- **Windows native** — builds with MSVC; I/O Completion Ports (IOCP) event loop; modules loaded as `.dll`
- Dotless server names, built-in reserved name list, automatic nick collision rename on server link

---

## Building

Ophion uses [Meson](https://mesonbuild.com/) + [Ninja](https://ninja-build.org/) as its sole build system. There is no `./configure` script. Meson 0.60 or later and Ninja 1.8 or later are required on all platforms.

### Dependencies

**Required on all platforms:**

| Dependency | Min version | Purpose |
|------------|-------------|---------|
| Meson | 0.60 | Build system |
| Ninja | 1.8 | Build executor |
| GCC or Clang | GCC 9 / Clang 10 | C11 compiler (MSVC 2019+ on Windows) |
| wolfSSL | 5.x | TLS + SASL crypto — **must be built with `--enable-opensslall`** |
| SQLite3 | 3.35 | Services and ban databases |

> `flex` and `bison` are **not required**. The configuration-file parser is pre-generated; the generators are probed only for future use and will not block the build if absent.

**Optional:**

| Dependency | Build flag | Available on | Enables |
|------------|------------|--------------|---------|
| Python 3.8+ | `-Dpython=enabled` | All | Python module bridge; setup wizard; newsd; discordd |
| PCRE2 (`libpcre2-8`) | `-Dfilter=enabled` | All | PCRE2 regex spam filter (`extensions/filter.so`) |
| libzstd | auto | All | zstd server-link compression (`STARTCOMPRESS`) |
| libmaxminddb | `-Dgeoip=enabled` | Linux / macOS / FreeBSD | GeoIP country/city/ASN lookups |
| liburing | `-Dio-uring=enabled` | **Linux only** | io_uring async I/O backend |

> **wolfSSL compatibility:** wolfSSL must be built with `--enable-opensslall` (or `--enable-opensslextra`). Since wolfSSL 5.8.0, `--enable-opensslall` and `--enable-opensslcoexist` are mutually exclusive. Distro packages that switched to coexist-only mode (e.g. Arch `wolfssl ≥ 5.8.4`) will fail the build. Build from source when in doubt:
> ```sh
> git clone https://github.com/wolfSSL/wolfssl && cd wolfssl
> ./autogen.sh
> ./configure --enable-opensslall --enable-keygen --prefix=/usr
> make && sudo make install
> ```

---

### Linux

#### Debian / Ubuntu

```sh
apt-get install build-essential meson ninja-build \
    libwolfssl-dev libsqlite3-dev \
    python3 python3-dev \
    libpcre2-dev libzstd-dev libmaxminddb-dev liburing-dev
```

> If `libwolfssl-dev` is not available in your release (it was added to Debian bookworm / Ubuntu 23.04), build wolfSSL from source as shown above and pass `--prefix=/usr/local`.

#### Fedora / RHEL / Rocky Linux

wolfSSL is not in the Fedora/RHEL package repositories; build it from source first (see the wolfSSL note above), then install the remaining dependencies:

```sh
dnf install gcc meson ninja-build \
    sqlite-devel \
    python3 python3-devel \
    pcre2-devel libzstd-devel libmaxminddb-devel liburing-devel
```

#### Arch Linux

The official `wolfssl` package (≥ 5.8.4) uses `--enable-opensslcoexist` and **will not work**. Install [`wolfssl-git`](https://aur.archlinux.org/packages/wolfssl-git) from the AUR (which builds with `--enable-opensslall`), or build from source. Then install the rest:

```sh
pacman -S base-devel meson ninja sqlite python pcre2 zstd libmaxminddb liburing
```

#### Alpine Linux

```sh
apk add build-base meson ninja-build wolfssl-dev sqlite-dev \
    python3 python3-dev \
    pcre2-dev zstd-dev libmaxminddb-dev liburing-dev
```

---

### macOS (Homebrew)

`liburing` (io_uring) is **Linux-only** and is not available on macOS. All other optional dependencies are available via Homebrew:

```sh
brew install meson ninja wolfssl sqlite python3 pcre2 zstd libmaxminddb
```

Configure with io_uring explicitly disabled:

```sh
meson setup build --prefix="$HOME/ircd" -Dio-uring=disabled
ninja -C build && ninja -C build install
```

> If Homebrew wolfSSL fails the build with a `wolfSSL OPENSSL_EXTRA` error, reinstall it with `brew reinstall wolfssl` or build from source (see above). Make sure Homebrew's prefix is on `PKG_CONFIG_PATH` if you see "wolfssl not found":
> ```sh
> export PKG_CONFIG_PATH="$(brew --prefix)/lib/pkgconfig:$PKG_CONFIG_PATH"
> ```

---

### FreeBSD

```sh
pkg install meson ninja wolfssl sqlite3 python3 pcre2 zstd libmaxminddb
```

`liburing` is Linux-specific; pass `-Dio-uring=disabled` (it is auto-disabled when absent, but being explicit avoids ambiguity). PCRE2 JIT is available on amd64 / arm64.

```sh
meson setup build --prefix="$HOME/ircd" -Dio-uring=disabled
ninja -C build && ninja -C build install
```

---

### Windows (MSVC)

Ophion builds natively on Windows using the **MSVC** toolchain. `io_uring` is not available on Windows.

**1. Install Visual Studio 2019 or later** with the **Desktop development with C++** workload. The free [Community edition](https://visualstudio.microsoft.com/downloads/) is sufficient.

**2. Install Python 3.8+** from <https://python.org>. Check "Add Python to PATH" during setup.

**3. In a Developer Command Prompt for VS**, install Meson and Ninja:

```cmd
pip install meson ninja
```

**4. Install [vcpkg](https://vcpkg.io/)** and use it to get the library dependencies:

```cmd
git clone https://github.com/microsoft/vcpkg
cd vcpkg && bootstrap-vcpkg.bat && vcpkg integrate install
vcpkg install sqlite3:x64-windows pcre2:x64-windows zstd:x64-windows
cd ..
```

**5. Build wolfSSL from source** (vcpkg's wolfSSL is not built with `--enable-opensslall`):

```cmd
git clone https://github.com/wolfSSL/wolfssl && cd wolfssl
cmake -S . -B build_msvc -G "Visual Studio 17 2022" -A x64 ^
      -DWOLFSSL_OPENSSLALL=yes -DWOLFSSL_KEYGEN=yes ^
      -DCMAKE_INSTALL_PREFIX=C:\wolfssl
cmake --build build_msvc --config Release
cmake --install build_msvc --config Release
cd ..
```

**6. Configure and build Ophion** from the source directory in a Developer Command Prompt:

```cmd
set PKG_CONFIG_PATH=C:\wolfssl\lib\pkgconfig;%PKG_CONFIG_PATH%
set CMAKE_TOOLCHAIN_FILE=C:\vcpkg\scripts\buildsystems\vcpkg.cmake
meson setup build --prefix="%USERPROFILE%\ophion" ^
      -Dio-uring=disabled -Dgeoip=disabled
ninja -C build
ninja -C build install
```

> **Modules on Windows** are installed as `.dll` files (e.g. `m_ban.dll`) under `modules\` and `extensions\`.
>
> **GeoIP (`libmaxminddb`)** is not available via vcpkg. Pass `-Dgeoip=disabled` or build libmaxminddb from source.

---

### Build and Install

```sh
# Default — debug-optimised build, installed to /usr/local
meson setup build
ninja -C build
sudo ninja -C build install

# Home directory (no root needed)
meson setup build --prefix="$HOME/ircd"
ninja -C build && ninja -C build install

# Production / release build (full optimisation, no debug symbols)
meson setup build --buildtype=release --prefix=/opt/ophion
ninja -C build && sudo ninja -C build install

# Run from the build tree without installing (development)
./build/ircd/ophion -configfile ircd/ircd.conf.example
```

After `meson setup` completes, Meson prints a dependency summary. Confirm that wolfSSL, sqlite3, and any features you need show `YES` before building.

### Build Options

| Option | Default | Description |
|--------|---------|-------------|
| `filter` | `auto` | PCRE2 regex spam filter extension (requires libpcre2-8) |
| `io-uring` | `auto` | io_uring async I/O — **Linux only**; auto-disabled on macOS, FreeBSD, Windows |
| `python` | `auto` | Python 3 module bridge and setup wizard |
| `geoip` | `auto` | GeoIP lookups via libmaxminddb — not available on Windows via vcpkg; pass `-Dgeoip=disabled` |
| `discord` | `auto` | Discord bridge daemon (requires Python) |
| `newsd` | `auto` | News bot daemon (requires Python) |
| `nicklen` | `32` | Max nickname length (9–64) |
| `topiclen` | `390` | Max topic length (80–1024) |
| `whowas-history-length` | `15000` | WHOWAS ring size |
| `b_lto` | `true` | Link-time optimisation |
| `b_pie` | `true` | Position-independent executable (ignored by MSVC) |

```sh
# Example: production install to /opt/ophion with all optional features forced on
meson setup build --prefix=/opt/ophion --buildtype=release \
    -Dfilter=enabled -Dgeoip=enabled -Dpython=enabled
```

### Installed Layout

```
bin/
  ophion                — ircd binary  (ophion.exe on Windows)
  ophion-setup          — interactive configuration tool
  ophion-mkdhparam      — DH parameter generator (RFC 3526 FFDHE groups)
  ophion-mkfingerprint  — SPKI certificate fingerprint tool
  ophion-mkpasswd       — SHA-512 password hash helper
  discordd              — Discord bridge daemon
  newsd                 — News bot daemon (optional)
etc/
  ircd.conf             — server configuration
  news.conf             — news bot JSON configuration (created by setup.py or manually)
  ban.db                — persistent bans (K/D/X-lines, RESVs, GAGs)
  services.db           — services database
  tls/                  — TLS certificates
modules/                — loadable modules (.so on POSIX, .dll on Windows)
modules/autoload/       — modules loaded automatically on startup
modules/extensions/     — optional extension modules
modules/python/         — Python (.py) modules
logs/                   — log directory
```

### Troubleshooting

**`wolfSSL OPENSSL_EXTRA` configure error** — Your wolfSSL installation was built without `--enable-opensslall`. Rebuild from source as described in the wolfSSL note above.

**`wolfssl not found`** — If wolfSSL was installed to a non-standard prefix (e.g. `/usr/local`), set `PKG_CONFIG_PATH`:
```sh
export PKG_CONFIG_PATH="/usr/local/lib/pkgconfig:$PKG_CONFIG_PATH"
```
or pass the path explicitly: `meson setup build -Dpkg_config_path=/usr/local/lib/pkgconfig`.

**`sqlite3 not found`** — Install `libsqlite3-dev` (apt), `sqlite-devel` (dnf), `sqlite` (pacman), or `sqlite-dev` (apk). On some distros the pkg-config file is missing; Meson falls back to a direct library probe automatically.

**Build fails on macOS with linker warnings about `-z` flags** — These GNU ld flags are silently dropped on Apple ld via `get_supported_link_arguments()`; the warnings are harmless and the build will succeed.

**Python not found despite being installed** — Meson looks for `python3`. Ensure `python3` is in `PATH` and `python3-dev` (or `python3-devel`) is installed. On Windows, install Python from <https://python.org> and ensure it is on `PATH`.

---

## Quick Configuration

**Start here:** `python3 setup.py` — interactive wizard and management tool for `ircd.conf`. Covers server info, listeners, TLS, operators, server links, IRCX/PROP modules, GeoIP, spam filter, DNSBL, Discord bridge, news bot, and build/test. Edits `ircd.conf` without destroying formatting or comments.

```sh
python3 setup.py                    # first-time wizard (simple mode)
python3 setup.py --mode intermediate  # more options (TLS, server links)
python3 setup.py --mode advanced      # every option
python3 setup.py --manage           # manage existing config
python3 setup.py --rebuild          # incremental recompile after git pull
python3 setup.py --nuke             # clean wipe + full rebuild
python3 setup.py --checkconf        # 13-point config check + auto-repair
python3 setup.py --check-deps       # report missing build dependencies
python3 setup.py --version          # print version (2.1.0)
```

The wizard shows a step-progress bar `[██░░] Step N/M` and full `--help` lists all flags.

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

Operators authenticate via SASL **during connection registration** (before `001 Welcome`).
The traditional `OPER` command is a no-op stub and does not grant oper status.

### Authentication methods

| Method | How |
|--------|-----|
| SASL PLAIN | `CAP REQ :sasl` → `AUTHENTICATE PLAIN` → `AUTHENTICATE <base64(\0<blockname>\0<password>)>` |
| SASL EXTERNAL | `CAP REQ :sasl` → `AUTHENTICATE EXTERNAL` → `AUTHENTICATE =` (TLS client cert required) |
| IRCX AUTH | `AUTH PLAIN I :<base64>` or `AUTH EXTERNAL I` — IRCX-native auth, no `CAP REQ :sasl` needed |

SASL and IRCX AUTH must be completed **before** `NICK`/`USER` are accepted as the final
registration step.  Send `CAP END` after SASL to continue registration.

### IRCX mode on oper-up

When an oper authenticates via SASL during registration (before `001`), ophion
automatically activates IRCX mode for that client:

- `SetIRCX` and `SetNAMESX` flags are set so the client receives full multi-prefix
  output and UTF-8 nick support immediately.
- `RPL_IRCX` (800) is sent as soon as oper status is granted, signalling IRCX-aware
  clients (e.g. mIRC) to enter IRCX mode without requiring a separate `IRCX` command.
- Any IRCX-related client capabilities (e.g. `ophion/prop-notify`) are also
  auto-negotiated at this point.

Clients that oper up **mid-session** (after registration) receive the same treatment
via the `umode_changed` hook: `RPL_IRCX`, `SetIRCX`, and `SetNAMESX` are issued the
moment oper status is granted, regardless of whether the client has previously sent
the `IRCX` command.

### ircd.conf examples

```
# Password-based oper (password hashed with ophion-mkpasswd -m sha512)
operator "godoper" {
    user = "*@127.0.0.1";
    password = "$6$...";
    flags = encrypted;
    snomask = "+Zbfkrsuy";
    privset = "admin";
};

# Certificate-only oper (no password; TLS client cert fingerprint required)
operator "certoper" {
    fingerprint = "spki_sha512:deadbeef...128hexchars...";
    flags = certfp_only;
    privset = "admin";
};

# Combined: cert fingerprint + password (both must match)
operator "strictoper" {
    user = "*@*";
    password = "$6$...";
    fingerprint = "spki_sha512:deadbeef...128hexchars...";
    flags = encrypted;
    privset = "admin";
};
```

Get your SPKI-SHA512 fingerprint (stable across certificate renewal):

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

`mode:god` enables umode `+G`. While active, the oper joins any channel ignoring
bans/keys/limits, changes any channel mode, kicks any user, sends to `+m`/`+n`
channels, and auto-joins with `+q`. All actions are logged to opers.

---

## User Modes

| Mode | Name | Oper-only | Description |
|------|------|-----------|-------------|
| `+i` | Invisible | No | Hidden from NAMES/WHO unless sharing a channel |
| `+w` | Wallop | No | Receive WALLOPS |
| `+x` | Cloaked | No | Display cloaked hostname instead of real IP/hostname |
| `+g` | Callerid strict | No | Block messages not on ACCEPT list |
| `+B` | Callerid relaxed | No | Block messages from non-shared-channel non-accepted users |
| `+R` | Regonly | No | Block messages from unregistered users |
| `+C` | No-CTCP | No | Block CTCP requests (except ACTION) |
| `+D` | Deaf | No | Ignore all channel messages |
| `+Q` | Noforward | No | Unaffected by channel forwarding (`+f`) |
| `+Z` | SSL | No | Connected via TLS (auto-set) |
| `+o` | IRC operator | Yes | Grants IRC operator status (set on oper-up) |
| `+z` | GAG | Yes | Silenced globally (IRCX) |
| `+G` | God mode | Yes | Oper channel immunity (requires `mode:god`) |
| `+H` | Hide oper | Yes | Hide oper/admin status from WHOIS (auto-cleared on deoper) |
| `+K` | Anon-kill | Yes | KILL notices show `SYSTEM` (requires `mode:anonkill`) |
| `+M` | Operpeace | Yes | Immune to kick/mode/deop while `+G` is active |
| `+a` | Admin | Yes | Admin badge in WHOIS (requires `oper:admin`) |
| `+l` | Locops | Yes | Receive LOCOPS notices |
| `+s` | Servnotice | Yes | Receive server notices (enables snomask) |
| `+p` | Override | Yes | Override channel restrictions (requires `mode:override`) |
| `+S` | Service | Yes | Marks client as a network service (set by `make_pseudo_client`) |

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
| `EVENT` | Oper event subscriptions (CHANNEL/MEMBER/USER/SERVER/OPERSPY/OPERWALL/SNOMASK) |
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

## News Bot (m_news)

`m_news` is an **in-process** Python module that runs inside the ircd — no external bot process or IRC connection needed. It introduces a `NewsBot` pseudo-client that responds to `!news` commands in any channel it has joined, fetching RSS headlines from 19 sources in background threads.

Load and unload like any other module:

```
/modload m_news.py
/modunload m_news.py
```

### Commands

**User commands** (channel or PM to NewsBot):

| Command | Description |
|---------|-------------|
| `!news [N] [topic] [leaning] [source]` | Fetch up to N headlines (default 5, max 15) |
| `!sources [filter]` | List available source keys; filter by topic or leaning |
| `!newshelp` | Show usage summary |

**Oper-only commands** (IRC oper required):

| Command | Description |
|---------|-------------|
| `!newsjoin #channel` | Have NewsBot join a channel |
| `!newspart #channel` | Have NewsBot leave a channel |
| `!newsstatus` | Show per-source cache status |
| `!refresh [source]` | Force-refresh one or all sources |
| `!newsoper` | Show this list (PM only) |

**Topics:** `world` (default), `us`, `uk`, `politics`, `tech`, `science`, `business`, `finance`, `sports`, `health`, `environment`, `entertainment`

**Leanings:** `left`, `center-left`, `center`, `center-right`, `right`

**Sources:** `ap`, `reuters`, `bbc`, `aljazeera`, `guardian`, `nyt`, `npr`, `politico`, `hill`, `fox`, `ars`, `verge`, `wired`, `techcrunch`, `sciam`, `wsj`, `cnbc`, `espn`, `cbssports`

**Examples:**

```
!news                     → 5 world headlines (default mix)
!news 10 tech             → 10 technology headlines
!news bbc                 → BBC only
!news politics center-left → filtered by topic + leaning
!sources tech             → list tech-topic sources with cache status
```

### Configuration

Create `etc/news.conf` (done automatically by `setup.py --manage`):

```json
{
    "service_nick":       "NewsBot",
    "service_channels":   ["#news"],
    "max_headlines":      5,
    "cache_ttl":          300,
    "auto_post_interval": 0,
    "auto_post_channels": [],
    "auto_post_topic":    "world",
    "fetch_timeout":      15
}
```

| Key | Default | Description |
|-----|---------|-------------|
| `service_nick` | `NewsBot` | Pseudo-client nickname shown in channels |
| `service_channels` | `[]` | Channels to auto-join on module load |
| `max_headlines` | `5` | Headlines returned per `!news` query |
| `cache_ttl` | `300` | Seconds before re-fetching a source |
| `fetch_timeout` | `15` | curl `--max-time` timeout per feed in seconds |
| `auto_post_interval` | `0` | Seconds between scheduled auto-posts (0 = off) |
| `auto_post_channels` | `[]` | Channels to receive auto-posts |
| `auto_post_topic` | `world` | Topic used for auto-posts |

Configuration is reloaded when the module is unloaded and reloaded (`/modreload m_news.py`). Missing keys fall back to the built-in defaults above; unknown keys are ignored.

---

## Server Linking

Automatic SID generation: if no `sid =` is set, a SID is derived from the server name via FNV-1a. On collision the hub assigns a free SID via `SVSSID` and the leaf reconnects automatically.

### Authentication

Three authentication modes are supported. Both sides of the link must use the same mode.

**Password-based** (plaintext or encrypted with `flags = encrypted`):

```
class "servers" { ping_time = 30; max_number = 20; sendq = 2097152; };

/* hub */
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

**Certificate fingerprint only** (recommended — no password needed; requires TLS):

Generate each server's fingerprint from its TLS certificate:

```sh
ophion-mkfingerprint spki_sha512 /path/to/ssl.pem
```

Configure both sides with the other's fingerprint. Setting `fingerprint` automatically enables TLS:

```
/* hub — configured with leaf's fingerprint */
connect "leaf.example.com" {
    host = "10.0.0.2";
    port = 9999;
    hub_mask = "*";
    class = "servers";
    fingerprint = "spki_sha512:<leaf's 128 hex chars>";
};

/* leaf — configured with hub's fingerprint */
connect "hub.example.com" {
    host = "10.0.0.1";
    port = 9999;
    class = "servers";
    fingerprint = "spki_sha512:<hub's 128 hex chars>";
};
```

Any fingerprint method is supported (`spki_sha512`, `cert_sha256`, etc.) regardless of the server-wide `certfp_method` setting.

**TLS + password with pinned fingerprint** (both must match):

```
connect "peer.example.com" {
    host = "198.51.100.1";
    send_password = "linkpass";
    accept_password = "linkpass";
    port = 9999;
    class = "servers";
    flags = ssl, topicburst;
    fingerprint = "spki_sha512:<peer's fingerprint>";
};
```

### Transport upgrades

Negotiated after handshake (mutually exclusive):

| Capability | Command | Description |
|------------|---------|-------------|
| `ZSTD` | `STARTCOMPRESS` | zstd stream compression (requires libzstd) |
| `MSGPACK` | `STARTMSGPACK` | MessagePack binary framing (always compiled) |

### Server names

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
from ophion import me, log, find_channel

version     = "1.0"
description = "Example module"

def modinit():
    log(f"loaded on {me.name}")
    return True

def moddeinit():
    pass

@ophion.command("HELLO", handlers=["user", "oper"], min_params=0)
def cmd_hello(client, source, parc, parv):
    client.notice(
        f"Hello from {me.name}! "
        f"Uptime: {ophion.uptime_str()} — "
        f"you are {client.hostmask}"
    )

@ophion.hook("privmsg_channel")
def filter_msg(data):
    # data.approved = 0 writes back to the C struct — message is actually blocked
    if "badword" in (data.text or "").lower():
        data.approved = 0

@ophion.hook("channel_join")
def on_join(data):
    log(f"{data.client.name} joined {data.chptr.name}")
    # Kick banned accounts immediately
    if data.client.suser == "spammer":
        data.chptr.kick(data.client, "Account banned")

@ophion.timer(interval=300, name="heartbeat")
def heartbeat():
    log("heartbeat")
```

### API Quick Reference

**Lookups:** `find_client(nick)`, `find_named_client(name)`, `find_channel(name)`

**Send / server:** `sendto_one(client, text)`, `sendto_channel(channel, text)`, `broadcast(text)`, `snote(msg)`, `log(msg)`, `uptime()` → int, `uptime_str()` → str

**Client properties:** `name`, `host`, `sockhost`, `username`, `info`, `id`, `suser`, `is_oper`, `is_person`, `is_local`, `is_ssl`, `is_service`, `server`, `realhost`, `ts`, `hostmask`, `userhost`

**Client methods:** `send(text)`, `notice(text)`, `numeric(num, *args)`, `set_suser(account)`, `set_vhost(host)`, `disconnect(reason)`, `membership_in(channel)` → CHFL_\* flags

**Channel properties:** `name`, `topic`, `member_count`, `modes`, `ts`, `topic_info`, `topic_time`

**Channel methods:** `send(text)`, `members()`, `local_members()`, `is_member(client)`, `kick(target, reason, kicker=None)`, `invite(target)`, `set_topic(text, setter=None)`

**Network lists:** `clients()`, `local_clients()`, `channels()`

**Timers:** `@ophion.timer(interval, name)`, `schedule(name, fn, interval)`, `schedule_once(name, fn, delay)`, `cancel_timer(name)`, `active_timers()` — up to 64 active; auto-cancelled on unload

**Hook data:** fields `client`, `chptr`, `source_p`, `target_p`, `target`, `text`, `account_name`, `comment`, `approved`; setting `data.approved = 0` blocks the action in the C dispatch loop

**Membership flags:** `CHFL_VOICE` (+v), `CHFL_CHANOP` (+o), `CHFL_OWNER` (+q)

**Pseudo-clients (service bots):**

```python
bot = ophion.PseudoClient.create("BotName", "bots.example.net", "My Bot")
bot.join("#channel")
bot.say("#channel", "Hello!")
bot.op_in("#channel")      # give +o
bot.deop_in("#channel")    # remove +o
bot.quit("Goodbye")
```

See `doc/technical/pymod.txt` for the complete reference.

---

## License

GPL-2.0-or-later. Forked from charybdis (ircd-ratbox lineage). See `LICENSE` and `doc/credits-past.txt`.
