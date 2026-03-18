#!/usr/bin/env python3
"""
Ophion IRC Server — Interactive Setup & Configuration Manager
=============================================================

VERSION: 2.1.0

The all-in-one tool for installing, configuring, and managing an Ophion
IRC server.  No hand-editing of ircd.conf required.

━━━ First-time wizard modes ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  simple        Minimal required settings to get the server running.
                Loads all recommended IRCX modules automatically.
  intermediate  Common optional settings: TLS, flood limits, services,
                server links, PROXY v2.
  advanced      Every configurable option including PROP, access control,
                MSEQ, GeoIP, Discord bridge, spam filter, DNSBL.

━━━ Management menus ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  Server info        name, SID, description, network, nicklen
  Listen ports       add/remove/edit ports, TLS, PROXY v2, SNI, WebSocket
  Flood & limits     general{} knobs: flood, sendq, nick changes, etc.
  Operators          add/remove/list operator{} blocks, privsets, certfp
  Server links       connect{} blocks — password, certfp, or both; transport
                     modules: MSEQ, MessagePack, zstd compression
  SSL / TLS          self-signed cert or Let's Encrypt; DH params; client
                     certificate (certfp) authentication
  Services           nick/channel registration, memos, vhosts
  Channel limits     max_bans, max_prop, max_access, max_listx, displayed
                     usercount, +e exceptions, +I invex
  IRCX modules       channel modes, commands, PROP/ACCESS property system,
                     auditorium, whisper, oper godmode, events
  Python modules     load/unload .py extension modules (m_news.py, etc.)
  Discord bridge     IRC ↔ Discord relay with markdown, mentions, embeds
  Spam filter        scored glob/regex rules; live REHASH-safe management
  Connection filter  DNSBL zones + IP/CIDR blocklists
  GeoIP              country/city/ASN data in WHOIS, PROP, notices, extbans
  News bot           m_news.py — 19 RSS sources, !news / !sources commands
  Keep-alive cron    auto-restart crontab entry
  Build & install    meson dependency check, compile, install to prefix
  Rebuild            incremental recompile after git pull
  Nuke & rebuild     clean wipe + full rebuild
  Test runner        unit, smoke, and stress tests
  Config check       13-point syntax + semantic validation with auto-repair
  Repair paths       fix stale module/log/cert paths after prefix change

━━━ IRCX PROP overview ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

PROP is the IRCX key/value property system.  Properties attach to:
  Channels    via  PROP #channel KEY :value   (depth capped by max_prop)
  Users       via  PROP nick KEY :value        (rate-capped by prop_flood)
  Accounts    persisted across sessions via m_ircx_prop_entity_account

Nick + PROP integration gives every registered nick/account a persistent
property namespace.  prop_flood_count / prop_flood_time in general{} and
max_prop in channel{} are both configured here.

━━━ Certificate fingerprint (certfp) auth ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  Operator blocks  — password, certfp, or certfp-only (SASL EXTERNAL)
  Connect blocks   — password, certfp, or certfp+password combined
  Default method   — spki_sha512 (fingerprint survives cert renewal)
  Helper binary    — ophion-mkfingerprint computes fingerprints from PEM files

━━━ Usage ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  python3 setup.py [--config PATH] [--mode simple|intermediate|advanced]
  python3 setup.py --manage         manage existing config
  python3 setup.py --rebuild        incremental recompile after git pull
  python3 setup.py --nuke           wipe + full clean rebuild
  python3 setup.py --build          build & install wizard only
  python3 setup.py --test           open test runner
  python3 setup.py --checkconf      check and auto-repair ircd.conf
  python3 setup.py --check-deps     report missing build dependencies
  python3 setup.py --version        print version and exit
"""

import sys
import os
import re
import json
import subprocess
import shutil
import argparse
import datetime
import hashlib
import hmac
import struct
import base64
import gzip as _gzip
import tempfile
import urllib.request

# ---------------------------------------------------------------------------
# Version
# ---------------------------------------------------------------------------
VERSION = "2.1.0"

# ---------------------------------------------------------------------------
# Default config path — overridden by meson configure_file at install time.
# When run directly from the source tree use --config to specify the path.
# ---------------------------------------------------------------------------
DEFAULT_CONF = "@ETC_DIR@/ircd.conf"
DEFAULT_TLS_DIR = "@ETC_DIR@/tls"

# ---------------------------------------------------------------------------
# Built-in privset definitions (shown as suggestions)
# ---------------------------------------------------------------------------
PRIVSET_PRESETS = {
    # full: every privilege — suitable for a server owner/head admin.
    "full": (
        "oper:info, oper:kill_global, oper:kill, oper:ban, oper:ban_global,\n"
        "\t\toper:server, oper:admin, oper:spy, oper:notice,\n"
        "\t\toper:routing, oper:cmodes, oper:dehelper, oper:extendchans,\n"
        "\t\tauspex,\n"
        "\t\tmode:god, mode:auto_op, mode:auto_admin,\n"
        "\t\tmode:override, mode:anonkill,\n"
        "\t\tmode:servnotice, mode:helpops, snomask:nick_changes"
    ),
    # standard: global operator — kill, ban, server mgmt, routing, remote bans.
    "standard": (
        "oper:info, oper:kill_global, oper:kill, oper:ban, oper:ban_global,\n"
        "\t\toper:server, oper:notice,\n"
        "\t\tauspex, mode:servnotice"
    ),
    # helpop: minimal — local kill and visibility only.
    "helpop": (
        "oper:info, oper:kill, auspex,\n"
        "\t\tmode:servnotice"
    ),
}

# Human-readable descriptions for each preset (used in menus)
PRIVSET_DESCRIPTIONS = {
    "full":     "all privileges — server owner / head admin (recommended)",
    "standard": "global operator — kill, ban, rehash, routing, remote bans",
    "helpop":   "minimal — local kill and visibility only",
    "custom":   "enter privileges manually",
    "existing": "use a privset already defined in this config",
}

# ---------------------------------------------------------------------------
# Terminal helpers
# ---------------------------------------------------------------------------

def _bold(t):    return f"\033[1m{t}\033[0m"
def _green(t):   return f"\033[32m{t}\033[0m"
def _yellow(t):  return f"\033[33m{t}\033[0m"
def _red(t):     return f"\033[31m{t}\033[0m"
def _cyan(t):    return f"\033[36m{t}\033[0m"
def _dim(t):     return f"\033[2m{t}\033[0m"
def _magenta(t): return f"\033[35m{t}\033[0m"
def _blue(t):    return f"\033[34m{t}\033[0m"
def _white(t):   return f"\033[97m{t}\033[0m"

# Width used for section/subsection decorators
_W = 66


class GoBack(Exception):
    """Raised from prompt() when the user types 'b' or 'back' to navigate backwards."""


def section(title):
    """Print a prominent top-level section header with box-drawing borders."""
    bar = "═" * _W
    print()
    print(_cyan(f"╔{bar}╗"))
    pad = _W - len(title) - 2
    print(_cyan("║ ") + _bold(_white(title)) + " " * pad + _cyan(" ║"))
    print(_cyan(f"╚{bar}╝"))


def subsection(title):
    """Print a secondary section divider."""
    print()
    line = f"  ┌─ {title} "
    line += "─" * max(0, _W - len(line) + 3) + "┐"
    print(_blue(line))


def _divider(label=""):
    """Print a thin horizontal rule, optionally with a centred label."""
    if label:
        side = (_W - len(label) - 2) // 2
        print(_dim("  " + "─" * side + " " + label + " " + "─" * side))
    else:
        print(_dim("  " + "─" * _W))


def info(msg):  print(f"  {_cyan('ℹ')}  {msg}")
def ok(msg):    print(f"  {_green('✔')}  {msg}")
def warn(msg):  print(f"  {_yellow('▲')}  {msg}")
def err(msg):   print(f"  {_red('✘')}  {msg}")

def prompt(question, default=None, choices=None, hint=None, back=False, secret=False):
    """
    Prompt the user for input.

    Parameters
    ----------
    question  : str   — question text shown in bold
    default   : str   — value returned when the user presses Enter without input
    choices   : list  — restrict input to this set of values
    hint      : str   — extra hint text appended after the choice list (numeric menus)
    back      : bool  — if True, typing "b" or "back" raises GoBack
    secret    : bool  — if True, use getpass so input is not echoed (passwords)
    """
    import getpass as _getpass

    # Secret/password prompts: simple getpass, no choices/back support needed.
    if secret:
        dflt_hint = f" [{default}]" if default else " [leave blank to skip]"
        label = f"  {_bold(question)}{dflt_hint}: "
        while True:
            try:
                val = _getpass.getpass(label)
            except (EOFError, KeyboardInterrupt):
                print(); sys.exit(0)
            if not val and default is not None:
                return default
            return val
    # Detect whether choices are already-numeric menu items (digits only).
    # If so, keep the original inline-hint behaviour.
    # Otherwise show a numbered list so users never have to type words.
    named_choices = (
        choices is not None and
        not all(c.lstrip('-').isdigit() for c in choices)
    )

    back_hint = _dim("  (b=back)") if back else ""

    if named_choices:
        # Build a numbered-list display
        print(f"  {_bold(question)}{back_hint}")
        for i, c in enumerate(choices, 1):
            dflt_marker = _dim("  ← default") if (default and c.lower() == default.lower()) else ""
            print(f"    {i}) {c.capitalize()}{dflt_marker}")
        if hint:
            print(f"  {_dim(hint)}")
        num_map  = {str(i): choices[i - 1].lower() for i in range(1, len(choices) + 1)}
        word_map = {c.lower(): c.lower() for c in choices}
        while True:
            try:
                val = input(f"  Choice [1-{len(choices)}]: ").strip()
            except (EOFError, KeyboardInterrupt):
                print(); sys.exit(0)
            if val.lower() in ("exit", "-1"):
                print(); sys.exit(0)
            if back and val.lower() in ("b", "back"):
                raise GoBack()
            if not val and default is not None:
                return default.lower()
            if val in num_map:
                return num_map[val]
            if val.lower() in word_map:
                return word_map[val.lower()]
            print(f"  {_red(f'Please enter a number 1–{len(choices)}.')}")
    else:
        inline_hint = ""
        if hint:
            inline_hint = f" {_dim(hint)}"
        elif choices:
            inline_hint = f" [{'/'.join(choices)}]"
        elif default is not None:
            inline_hint = f" [{default}]"
        if back:
            inline_hint += back_hint
        while True:
            try:
                val = input(f"  {_bold(question)}{inline_hint}: ").strip()
            except (EOFError, KeyboardInterrupt):
                print(); sys.exit(0)
            if val.lower() in ("exit", "-1"):
                print(); sys.exit(0)
            if back and val.lower() in ("b", "back"):
                raise GoBack()
            if not val and default is not None:
                return default
            if choices:
                if val.lower() in [c.lower() for c in choices]:
                    return val.lower()
                print(f"  {_red('Please choose:')} {', '.join(choices)}")
                continue
            if val:
                return val
            print(f"  {_red('This field is required.')}")

def prompt_yn(question, default="yes", back=False):
    ans = prompt(question, default=default, choices=["yes", "no"], back=back)
    return ans.lower() in ("yes", "y")

def prompt_int(question, default=None, min_val=None, max_val=None):
    hint = f" [{default}]" if default is not None else ""
    while True:
        try:
            val = input(f"  {_bold(question)}{hint}: ").strip()
        except (EOFError, KeyboardInterrupt):
            print(); sys.exit(0)
        if val.lower() in ("exit", "-1"):
            print(); sys.exit(0)
        if not val and default is not None:
            return default
        try:
            n = int(val)
        except ValueError:
            print(f"  {_red('Please enter a number.')}")
            continue
        if min_val is not None and n < min_val:
            print(f"  {_red(f'Minimum: {min_val}')}"); continue
        if max_val is not None and n > max_val:
            print(f"  {_red(f'Maximum: {max_val}')}"); continue
        return n

# ---------------------------------------------------------------------------
# Password hashing — built-in SHA-512 crypt (no external tools required)
# ---------------------------------------------------------------------------

def _sha512_crypt(password, salt=None):
    """
    Pure-Python SHA-512 crypt ($6$) implementation.
    Produces the same output as `ophion-mkpasswd -y` or `mkpasswd -m sha-512`.
    """
    if salt is None:
        import os as _os
        raw = _os.urandom(12)
        # base64url-like alphabet used by crypt
        _b64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        salt = ''.join(_b64[b % 64] for b in raw)[:16]

    if isinstance(password, str):
        password = password.encode()
    if isinstance(salt, str):
        salt = salt.encode()

    # Try the standard library first (fastest, always correct)
    try:
        import crypt as _crypt
        return _crypt.crypt(password.decode(), f'$6${salt.decode()}$')
    except Exception:
        pass

    # Fall back to subprocess (ophion-mkpasswd or system mkpasswd)
    for cmd in [
        ["ophion-mkpasswd", "-y", "-s", salt.decode(), "-p", password.decode()],
        ["mkpasswd", "-m", "sha-512", "--salt", salt.decode(), password.decode()],
    ]:
        prog = shutil.which(cmd[0])
        if prog:
            r = subprocess.run([prog] + cmd[1:], capture_output=True, text=True)
            if r.returncode == 0:
                return r.stdout.strip()

    # Pure Python fallback (slower but dependency-free)
    return _sha512_crypt_pure(password, salt)


def _sha512_crypt_pure(password, salt):
    """
    Pure-Python SHA-512 crypt as specified in:
    https://www.akkadia.org/docs/SHA-crypt.txt
    """
    ROUNDS_DEFAULT = 5000
    HASH = hashlib.sha512
    B64  = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

    def b64_encode(b):
        out = []
        for i in range(0, len(b), 3):
            chunk = b[i:i+3]
            while len(chunk) < 3:
                chunk += b'\x00'
            v = chunk[0] | (chunk[1] << 8) | (chunk[2] << 16)
            for _ in range(4):
                out.append(B64[v & 0x3f])
                v >>= 6
        return ''.join(out)

    def _sha512_crypt_inner(password, salt, rounds=ROUNDS_DEFAULT):
        # Steps from SHA-crypt spec
        # Step 1-4
        A = HASH(password + salt + password).digest()
        # Step 5-8
        B = HASH(password + salt)
        # Step 9
        for _ in range(len(password) // 64):
            B.update(A)
        B.update(A[:len(password) % 64])
        B = B.digest()
        # Step 10
        Bdigest = B
        C = HASH(password)
        for _ in range(len(password)):
            C.update(Bdigest)
        C = C.digest()
        # Step 11
        P = b''
        plen = len(password)
        while plen:
            P += C[:min(plen, 64)]
            plen -= 64
        P = P[:len(password)]
        # Step 12-14
        S = b''
        slen = 16 + A[0]
        while slen:
            S += hashlib.sha512(salt + B).digest()[:min(slen, 64)]
            slen -= 64
        S = S[:16 + A[0]]
        # Step 21: rounds of SHA-512
        C2 = A
        for i in range(rounds):
            Cn = HASH()
            Cn.update(P if (i % 2) else C2)
            if i % 3:
                Cn.update(S)
            if i % 7:
                Cn.update(P)
            Cn.update(C2 if (i % 2) else P)
            C2 = Cn.digest()
        # Permuted output
        perm = [42,21,0,1,22,43,44,23,2,3,24,45,46,25,4,5,26,47,48,27,6,
                7,28,49,50,29,8,9,30,51,52,31,10,11,32,53,54,33,12,13,34,
                55,56,35,14,15,36,57,58,37,16,17,38,59,60,39,18,19,40,61,
                62,41,20,63]
        final = bytes(C2[p] for p in perm)
        return final

    rounds = ROUNDS_DEFAULT
    h = _sha512_crypt_inner(password, salt, rounds)
    encoded = _b64_sha512(h)
    return f"$6${salt.decode()}${encoded}"


def _b64_sha512(h):
    B64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    def enc3(a, b, c, n):
        v = a | (b << 8) | (c << 16)
        return ''.join(B64[(v >> (6*i)) & 0x3f] for i in range(n))
    return (
        enc3(h[0],  h[21], h[42], 4) + enc3(h[22], h[43], h[1],  4) +
        enc3(h[44], h[2],  h[23], 4) + enc3(h[3],  h[24], h[45], 4) +
        enc3(h[25], h[46], h[4],  4) + enc3(h[5],  h[26], h[47], 4) +
        enc3(h[48], h[6],  h[27], 4) + enc3(h[28], h[49], h[7],  4) +
        enc3(h[8],  h[29], h[50], 4) + enc3(h[30], h[51], h[9],  4) +
        enc3(h[10], h[31], h[52], 4) + enc3(h[32], h[53], h[11], 4) +
        enc3(h[12], h[33], h[54], 4) + enc3(h[34], h[55], h[13], 4) +
        enc3(h[14], h[35], h[56], 4) + enc3(h[36], h[57], h[15], 4) +
        enc3(h[16], h[37], h[58], 4) + enc3(h[38], h[59], h[17], 4) +
        enc3(h[18], h[39], h[60], 4) + enc3(h[40], h[61], h[19], 4) +
        enc3(h[20], h[41], h[62], 4) + enc3(0,      0,     h[63], 2)
    )


def get_password(label="Password", allow_plain=True):
    """
    Prompt for a password and optionally hash it.
    Returns (hash_or_plain, is_encrypted) tuple.
    """
    pw = prompt(label)
    if allow_plain:
        encrypt = prompt_yn("Encrypt this password (recommended)?", default="yes")
    else:
        encrypt = True
    if encrypt:
        hashed = _sha512_crypt(pw)
        ok(f"SHA-512 hash: {hashed[:30]}...")
        return hashed, True
    else:
        warn("Storing password in PLAINTEXT — only use this on trusted networks.")
        return pw, False


# ---------------------------------------------------------------------------
# Certificate fingerprint helper
# ---------------------------------------------------------------------------

def _find_mkfingerprint():
    """Return path to ophion-mkfingerprint binary, or None if not found.

    Search order:
      1. $PATH (installed system binary)
      2. meson build tree  (build/tools/, builddir/tools/)
      3. install prefix bin/ next to this script
    """
    script_dir = os.path.dirname(os.path.abspath(__file__))
    src_root   = os.path.dirname(script_dir)   # parent of tools/

    candidates = [
        shutil.which("ophion-mkfingerprint"),
        # meson build output
        os.path.join(src_root, "build",    "tools", "ophion-mkfingerprint"),
        os.path.join(src_root, "builddir", "tools", "ophion-mkfingerprint"),
        # installed alongside setup.py
        os.path.join(src_root, "bin", "ophion-mkfingerprint"),
    ]
    return next((p for p in candidates if p and os.path.isfile(p)), None)


def _ensure_mkfingerprint():
    """Try to build ophion-mkfingerprint via ninja if a build tree exists.

    mkfingerprint.c depends on internal library headers so it cannot be
    compiled standalone — it needs the full meson build tree.  If a build
    directory with a build.ninja file exists, run ninja on just that target.
    Returns the binary path on success, None otherwise.
    """
    script_dir = os.path.dirname(os.path.abspath(__file__))
    src_root   = os.path.dirname(script_dir)

    for build_subdir in ("build", "builddir"):
        build_dir = os.path.join(src_root, build_subdir)
        if not os.path.isfile(os.path.join(build_dir, "build.ninja")):
            continue

        ninja = shutil.which("ninja") or shutil.which("ninja-build")
        if not ninja:
            continue

        info("Building ophion-mkfingerprint from source tree…")
        r = subprocess.run(
            [ninja, "-C", build_dir, "tools/ophion-mkfingerprint"],
            capture_output=True,
        )
        if r.returncode != 0:
            # Try without the subdirectory prefix (some meson versions differ)
            r = subprocess.run(
                [ninja, "-C", build_dir, "ophion-mkfingerprint"],
                capture_output=True,
            )

        bin_path = os.path.join(build_dir, "tools", "ophion-mkfingerprint")
        if os.path.isfile(bin_path):
            ok("Built ophion-mkfingerprint successfully.")
            return bin_path

    return None


def get_cert_fingerprint(cert_path):
    """Return SPKI-SHA512 fingerprint of a PEM certificate file.

    Hashes the SubjectPublicKeyInfo (public key) with SHA-512, matching the
    server's default certfp_method = spki_sha512.  The fingerprint survives
    certificate renewal as long as the private key stays the same.

    Returns a string like "spki_sha512:<hexdigest>" ready for use in an
    operator{} or connect{} fingerprint = line, or None on error.
    """
    mkfp = _find_mkfingerprint()

    # Not found — try building it from the meson build tree
    if not mkfp:
        info("ophion-mkfingerprint not found — attempting to build from source…")
        mkfp = _ensure_mkfingerprint()

    if not mkfp:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        src_root   = os.path.dirname(script_dir)
        checked = [
            p for p in [
                shutil.which("ophion-mkfingerprint"),
                os.path.join(src_root, "build",    "tools", "ophion-mkfingerprint"),
                os.path.join(src_root, "builddir", "tools", "ophion-mkfingerprint"),
                os.path.join(src_root, "bin", "ophion-mkfingerprint"),
            ] if p
        ]
        warn("ophion-mkfingerprint not found.  Checked: " + ", ".join(checked))
        warn("Run 'meson compile -C build' first or use 'python3 setup.py --rebuild'.")
        return None

    r = subprocess.run([mkfp, "spki_sha512", cert_path],
                       capture_output=True, text=True)
    if r.returncode == 0:
        fp = r.stdout.strip()
        if fp:
            return fp   # "spki_sha512:<hexdigest>"
        warn("ophion-mkfingerprint produced empty output.")
        return None
    warn(f"ophion-mkfingerprint failed (exit {r.returncode}): {r.stderr.strip()}")
    return None


# Known certfp prefix strings produced by the ircd for all methods
_CERTFP_PREFIXES = (
    "cert_sha1:", "cert_sha256:", "cert_sha512:",
    "spki_sha256:", "spki_sha512:",
)


def normalize_certfp(raw):
    """Normalise a user-supplied certificate fingerprint string.

    Accepted input formats:
      spki_sha512:<hexdigest>        already-prefixed string → lower-case as-is
      cert_sha256:<hexdigest>        any recognised prefix   → lower-case as-is
      AA:BB:CC:...                   legacy SHA-1 colon-separated hex
                                     → cert_sha1:<hex>
      <hexdigest>                    bare hex without prefix → returned as-is
    """
    s = raw.strip()
    # Already prefixed with a known method tag
    for pfx in _CERTFP_PREFIXES:
        if s.lower().startswith(pfx):
            return s.lower()
    # Legacy SHA-1 colon-separated output: "AA:BB:CC:..." (20-byte = 60 chars with colons)
    if re.fullmatch(r'([0-9A-Fa-f]{2}:){19}[0-9A-Fa-f]{2}', s):
        return "cert_sha1:" + s.replace(":", "").lower()
    # Bare hex or other format — return lower-cased; let the ircd validate
    return s.lower()


# ---------------------------------------------------------------------------
# TLS / SSL helpers
# ---------------------------------------------------------------------------

def setup_selfsigned(tls_dir, server_name):
    """Generate a self-signed RSA-4096 cert+key pair via the wolfssl CLI."""
    ssl_tool = shutil.which("wolfssl")
    if not ssl_tool:
        err("wolfssl CLI not found.  Install wolfssl and run again.")
        return None, None
    os.makedirs(tls_dir, exist_ok=True)
    cert = os.path.join(tls_dir, "server.crt")
    key  = os.path.join(tls_dir, "server.key")
    r = subprocess.run([
        ssl_tool, "req", "-x509", "-newkey", "rsa:4096",
        "-keyout", key, "-out", cert,
        "-days", "3650", "-nodes",
        "-subj", f"/CN={server_name}",
    ], capture_output=True, text=True)
    if r.returncode == 0:
        ok(f"Self-signed cert: {cert}")
        ok(f"Private key:      {key}")
        return cert, key
    else:
        err(f"Certificate generation failed:\n{r.stderr}")
        return None, None


def _certbot_install():
    """Try to install certbot if not present."""
    if shutil.which("certbot"):
        return True
    info("certbot not found.  Attempting to install...")
    _, _, pkg_manager, sudo_cmd = _detect_platform()
    # Map package-manager identifier → install command list.
    # FreeBSD's certbot lives under a versioned Python prefix in ports.
    _install_cmds = {
        "apt":     ["apt-get", "install", "-y", "certbot"],
        "dnf":     ["dnf",     "install", "-y", "certbot"],
        "yum":     ["yum",     "install", "-y", "certbot"],
        "pacman":  ["pacman",  "-S", "--noconfirm", "certbot"],
        "apk":     ["apk",     "add", "certbot"],
        "zypper":  ["zypper",  "install", "-y", "certbot"],
        "brew":    ["brew",    "install", "certbot"],
        "pkg":     ["pkg",     "install", "-y", "py311-certbot"],
        "pkg_add": ["pkg_add", "certbot"],
    }
    cmd = _install_cmds.get(pkg_manager)
    if cmd is None:
        err("Could not install certbot automatically (no supported package manager found).")
        info("Install it manually, e.g.:  sudo apt install certbot  or  sudo pacman -S certbot")
        return False
    # brew must NOT be run via sudo (Homebrew explicitly forbids it).
    effective_sudo = None if pkg_manager == "brew" else sudo_cmd
    r = _run_elevated(cmd, effective_sudo)
    if r is not None and r.returncode == 0 and shutil.which("certbot"):
        ok("certbot installed successfully.")
        return True
    err("Could not install certbot automatically.")
    info("Install it manually, e.g.:  sudo apt install certbot  or  sudo pacman -S certbot")
    return False


def setup_letsencrypt(tls_dir, domain, email=None, webroot=None, port=80):
    """Obtain a Let's Encrypt certificate via certbot."""
    if not _certbot_install():
        return None, None

    os.makedirs(tls_dir, exist_ok=True)
    certbot = shutil.which("certbot")

    cmd = [certbot, "certonly", "--non-interactive", "--agree-tos"]
    if email:
        cmd += ["--email", email]
    else:
        cmd += ["--register-unsafely-without-email"]

    if webroot:
        cmd += ["--webroot", "--webroot-path", webroot, "-d", domain]
    else:
        cmd += ["--standalone", "--http-01-port", str(port), "-d", domain]

    info(f"Running: {' '.join(cmd)}")
    r = subprocess.run(cmd)
    if r.returncode != 0:
        err("certbot failed.  Check the output above.")
        return None, None

    # Symlink into tls_dir
    le_dir = f"/etc/letsencrypt/live/{domain}"
    cert = os.path.join(le_dir, "fullchain.pem")
    key  = os.path.join(le_dir, "privkey.pem")
    if os.path.exists(cert) and os.path.exists(key):
        ok(f"Certificate: {cert}")
        ok(f"Private key: {key}")
        return cert, key
    err(f"Could not find certificate files under {le_dir}.")
    return None, None


def setup_renew_crontab(domain):
    """Add a crontab entry to auto-renew Let's Encrypt certs."""
    line = f"0 3 * * 1 certbot renew --quiet --post-hook 'pkill -HUP ophion || true'"
    _add_crontab_line(line, "letsencrypt-renew")
    ok("Weekly Let's Encrypt renewal cron job installed.")


# ---------------------------------------------------------------------------
# Keep-alive crontab
# ---------------------------------------------------------------------------

def setup_keepalive_crontab(conf_path, run_as="daemon"):
    """Add a crontab entry that restarts ophion if it is not running."""
    # Prefer whatever is in PATH; fall back to <prefix>/bin/ophion derived
    # from the config file path (<prefix>/etc/ircd.conf).
    _prefix = os.path.dirname(os.path.dirname(os.path.abspath(conf_path)))
    binary = (shutil.which("ophion") or
              os.path.join(_prefix, "bin", "ophion"))
    logfile = "@LOG_DIR@/ircd-out.log"
    line = (
        f"* * * * * pgrep -x ophion > /dev/null || "
        f"su -s /bin/sh {run_as} -c "
        f"'nohup {binary} -configfile {conf_path} "
        f">> {logfile} 2>&1 &'"
    )
    _add_crontab_line(line, "ophion-keepalive")
    ok("Ophion keep-alive cron job installed (checks every minute).")
    info("The server will be restarted automatically if it stops.")


def _add_crontab_line(line, tag):
    """Add a line to root's crontab if not already present."""
    r = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    existing = r.stdout if r.returncode == 0 else ""
    if line in existing or f"ophion-{tag}" in existing:
        info("Crontab entry already present — skipping.")
        return
    new_cron = existing.rstrip() + f"\n# ophion-{tag}\n{line}\n"
    subprocess.run(["crontab", "-"], input=new_cron, text=True)


# ---------------------------------------------------------------------------
# Platform detection and dependency management
# ---------------------------------------------------------------------------

def _detect_platform():
    """Return (os_type, distro, pkg_manager, sudo_cmd)."""
    import platform
    system = platform.system().lower()

    sudo_cmd = _find_sudo()

    if system == "darwin":
        return "macos", "macos", "brew", sudo_cmd
    if system == "freebsd":
        return "freebsd", "freebsd", "pkg", sudo_cmd
    if system == "openbsd":
        return "openbsd", "openbsd", "pkg_add", sudo_cmd

    # Linux — detect distro via /etc/os-release
    try:
        with open("/etc/os-release") as _f:
            _rel = {}
            for _ln in _f:
                if "=" in _ln:
                    _k, _v = _ln.strip().split("=", 1)
                    _rel[_k] = _v.strip('"')
        id_     = _rel.get("ID",      "").lower()
        id_like = _rel.get("ID_LIKE", "").lower()
    except OSError:
        id_ = id_like = ""

    if id_ in ("arch", "manjaro") or "arch" in id_like:
        return "linux", "arch", "pacman", sudo_cmd
    if id_ == "alpine":
        return "linux", "alpine", "apk", sudo_cmd
    if id_ in ("fedora", "rhel", "centos", "rocky", "almalinux") or \
            any(x in id_like for x in ("fedora", "rhel")):
        mgr = "dnf" if shutil.which("dnf") else "yum"
        return "linux", id_, mgr, sudo_cmd
    if id_ in ("debian", "ubuntu", "linuxmint", "pop") or "debian" in id_like:
        return "linux", id_, "apt", sudo_cmd

    # Generic Linux — pick whatever package manager is available
    for mgr in ("apt", "dnf", "yum", "pacman", "apk", "zypper"):
        if shutil.which(mgr):
            return "linux", "unknown", mgr, sudo_cmd

    return "linux", "unknown", None, sudo_cmd


def _find_sudo():
    """Return the best available privilege-escalation tool, or None."""
    for cmd in ("sudo", "doas", "pfexec"):
        if shutil.which(cmd):
            return cmd
    return None


def _run_elevated(cmd_list, sudo_cmd=None):
    """
    Run *cmd_list* with privilege escalation if needed.
    Uses sudo_cmd when we are not already root.  Returns the CompletedProcess
    or None if no escalation path is available.
    """
    if os.geteuid() == 0:
        return subprocess.run(cmd_list)
    if sudo_cmd:
        return subprocess.run([sudo_cmd] + cmd_list)
    err("Root privileges required but no sudo/doas/pfexec found.")
    err("Run the following command manually as root:")
    err("  " + " ".join(cmd_list))
    return None


# Dependency table:
#   name → (apt, dnf/yum, pacman, apk, brew, freebsd-pkg, openbsd-pkg_add, description, probe)
# probe is a zero-argument callable that returns True if the dep is already present.
_OPHION_DEPS = {
    "meson": (
        "meson", "meson", "meson", "meson", "meson", "meson", "meson",
        "Meson build system",
        lambda: bool(shutil.which("meson")),
    ),
    "ninja": (
        "ninja-build", "ninja-build", "ninja", "ninja-build",
        "ninja", "ninja", "ninja",
        "Ninja build executor",
        lambda: bool(shutil.which("ninja") or shutil.which("ninja-build")),
    ),
    "flex": (
        "flex", "flex", "flex", "flex",
        "flex", "flex", "flex",
        "Flex lexer generator (required for config parser)",
        lambda: bool(shutil.which("flex")),
    ),
    "bison": (
        "bison", "bison", "bison", "bison",
        "bison", "bison", "bison",
        "Bison parser generator (required for config parser)",
        lambda: bool(shutil.which("bison")),
    ),
    "gcc": (
        "gcc", "gcc", "gcc", "gcc", None, "gcc", "gcc",
        "C compiler (gcc or clang)",
        lambda: bool(shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")),
    ),
    "pkg-config": (
        "pkg-config", "pkgconf", "pkgconf", "pkgconf",
        "pkg-config", "pkgconf", "pkgconf",
        "pkg-config / pkgconf",
        lambda: bool(shutil.which("pkg-config") or shutil.which("pkgconf")),
    ),
    "wolfssl": (
        "libwolfssl-dev", "wolfssl-devel", "wolfssl", "wolfssl-dev",
        "wolfssl", "wolfssl", "wolfssl",
        "WolfSSL TLS library",
        lambda: _wolfssl_ok(),
    ),
    "sqlite3": (
        "libsqlite3-dev", "sqlite-devel", "sqlite", "sqlite-dev",
        "sqlite3", "sqlite3", "sqlite3",
        "SQLite3 library",
        lambda: _pkg_config_ok("sqlite3"),
    ),
    "python3": (
        "python3-dev", "python3-devel", "python", "python3-dev",
        "python3", "python3", "python3",
        "Python 3 embed headers (required for Python module support)",
        lambda: _python3_embed_ok(),
    ),
    "libmaxminddb": (
        "libmaxminddb-dev", "libmaxminddb-devel", "libmaxminddb", "libmaxminddb-dev",
        "libmaxminddb", "libmaxminddb", "libmaxminddb",
        "MaxMind DB library (optional — required for GeoIP/ASN lookup)",
        lambda: _pkg_config_ok("libmaxminddb") or bool(shutil.which("mmdblookup")),
    ),
    "pcre2": (
        "libpcre2-dev", "pcre2-devel", "pcre2", "pcre2-dev",
        "pcre2", "pcre2", "pcre2",
        "PCRE2 regex library (optional — required for the filter extension)",
        lambda: _pkg_config_ok("libpcre2-8"),
    ),
}

_DEP_IDX = {"apt": 0, "dnf": 1, "yum": 1, "pacman": 2, "apk": 3,
            "brew": 4, "pkg": 5, "pkg_add": 6}


def _pkg_config_ok(name):
    """Return True if pkg-config reports *name* as available."""
    pc = shutil.which("pkg-config") or shutil.which("pkgconf")
    if not pc:
        return False
    return subprocess.run([pc, "--exists", name],
                          capture_output=True).returncode == 0


def _python3_embed_ok():
    """Return True if Python 3 embed headers are available for pymod.c.

    Checks pkg-config for 'python3-embed' (Python 3.8+) or 'python3',
    then falls back to checking that the python3-config --embed flag works.
    On Arch Linux the 'python' package bundles headers, so this usually
    passes automatically once python3 is installed.
    """
    if _pkg_config_ok("python3-embed") or _pkg_config_ok("python3"):
        return True
    # Fallback: try python3-config --ldflags --embed
    py3cfg = shutil.which("python3-config")
    if py3cfg:
        result = subprocess.run([py3cfg, "--ldflags", "--embed"],
                                capture_output=True)
        if result.returncode == 0:
            return True
    return bool(shutil.which("python3") or shutil.which("python"))


def _wolfssl_ok():
    """
    Return True if wolfSSL headers and library are present.

    Mirrors the meson.build detection logic: try pkg-config first, then
    fall back to probing common include prefixes for wolfssl/options.h
    (handles custom source installs without a .pc file, e.g. wolfssl built
    from source and installed to /usr/local).  No special build flags such
    as --enable-opensslextra are required; a plain wolfSSL build suffices.
    """
    if _pkg_config_ok("wolfssl"):
        return True
    _probe_dirs = [
        "/usr/include",
        "/usr/local/include",
        "/opt/local/include",
        "/opt/homebrew/include",
    ]
    for d in _probe_dirs:
        if os.path.isfile(os.path.join(d, "wolfssl", "options.h")):
            return True
    return False


def _dep_pkg_name(dep_name, pkg_manager):
    """Return the package name for *dep_name* on *pkg_manager*."""
    idx = _DEP_IDX.get(pkg_manager, 0)
    row = _OPHION_DEPS.get(dep_name)
    if row is None:
        return dep_name
    pkg = row[idx]
    return pkg or dep_name


def check_deps():
    """
    Check all build dependencies.
    Returns (all_ok: bool, missing: set[str]).
    """
    missing = set()
    for name, row in _OPHION_DEPS.items():
        probe = row[8]
        try:
            installed = bool(probe())
        except Exception:
            installed = False
        if not installed:
            missing.add(name)
    return (not missing), missing


def show_dep_status():
    """Print a dependency status table. Returns (all_ok, missing_set)."""
    section("Dependency Check")
    all_ok = True
    missing = set()
    for name, row in _OPHION_DEPS.items():
        desc  = row[7]
        probe = row[8]
        try:
            installed = bool(probe())
        except Exception:
            installed = False
        mark   = _green("✓") if installed else _red("✗")
        status = _green("OK      ") if installed else _red("MISSING ")
        print(f"  [{mark}]  {name:<20} {status}  {desc}")
        if not installed:
            all_ok = False
            missing.add(name)
    print()
    return all_ok, missing


def install_missing_deps(missing, pkg_manager, sudo_cmd):
    """
    Offer to install *missing* build dependencies using *pkg_manager*.
    Returns True if the user accepted and the install appeared to succeed.
    """
    if not missing:
        return True
    if not pkg_manager:
        warn("Cannot determine a package manager.  Install the missing packages manually.")
        return False

    # Build list of package names (deduplicated)
    pkgs = list(dict.fromkeys(
        _dep_pkg_name(n, pkg_manager) for n in missing
        if _dep_pkg_name(n, pkg_manager)
    ))

    info(f"Missing dependencies: {', '.join(sorted(missing))}")
    info(f"Package manager     : {pkg_manager}")
    info(f"Packages to install : {' '.join(pkgs)}")
    print()
    info("You can exit now to install these packages manually, or let the")
    info("wizard install them for you (requires root / sudo).")
    print()
    print("  1) Install now (using " + pkg_manager + ")")
    print("  2) Show install command and exit so I can run it manually")
    print("  0) Skip and continue anyway (build may fail)")
    choice = prompt("Choice", default="1", choices=["0", "1", "2"])

    if choice == "2":
        # Print the manual command and exit so the user can copy/paste
        if pkg_manager == "apt":
            print()
            ok("Run these commands, then re-run ophion-setup:")
            print(f"  sudo apt-get update")
            print(f"  sudo apt-get install -y {' '.join(pkgs)}")
        elif pkg_manager in ("dnf", "yum"):
            print()
            ok("Run this command, then re-run ophion-setup:")
            print(f"  sudo {pkg_manager} install -y {' '.join(pkgs)}")
        elif pkg_manager == "pacman":
            print()
            ok("Run this command, then re-run ophion-setup:")
            print(f"  sudo pacman -S --noconfirm {' '.join(pkgs)}")
        elif pkg_manager == "apk":
            print()
            ok("Run this command, then re-run ophion-setup:")
            print(f"  sudo apk add --no-cache {' '.join(pkgs)}")
        elif pkg_manager == "brew":
            print()
            ok("Run this command, then re-run ophion-setup:")
            print(f"  brew install {' '.join(pkgs)}")
        elif pkg_manager == "pkg":
            print()
            ok("Run this command, then re-run ophion-setup:")
            print(f"  sudo pkg install -y {' '.join(pkgs)}")
        elif pkg_manager == "pkg_add":
            print()
            ok("Run this command, then re-run ophion-setup:")
            print(f"  doas pkg_add {' '.join(pkgs)}")
        else:
            info(f"Install: {' '.join(pkgs)}")
        sys.exit(0)

    if choice == "0":
        warn("Skipping dependency installation.  Build may fail.")
        return False

    # choice == "1" — install now
    if pkg_manager == "apt":
        _run_elevated(["apt-get", "update", "-qq"], sudo_cmd)
        r = _run_elevated(["apt-get", "install", "-y"] + pkgs, sudo_cmd)
    elif pkg_manager in ("dnf", "yum"):
        r = _run_elevated([pkg_manager, "install", "-y"] + pkgs, sudo_cmd)
    elif pkg_manager == "pacman":
        r = _run_elevated(["pacman", "-S", "--noconfirm"] + pkgs, sudo_cmd)
    elif pkg_manager == "apk":
        r = _run_elevated(["apk", "add", "--no-cache"] + pkgs, sudo_cmd)
    elif pkg_manager == "brew":
        r = subprocess.run(["brew", "install"] + pkgs)
    elif pkg_manager == "pkg":
        r = _run_elevated(["pkg", "install", "-y"] + pkgs, sudo_cmd)
    elif pkg_manager == "pkg_add":
        r = _run_elevated(["pkg_add"] + pkgs, sudo_cmd)
    else:
        warn(f"Unsupported package manager: {pkg_manager}")
        return False

    if r is not None and r.returncode == 0:
        ok("Dependencies installed successfully.")
        return True
    else:
        err("Some packages may have failed — check the output above.")
        return False


# ---------------------------------------------------------------------------
# Source-tree / install-directory detection
# ---------------------------------------------------------------------------

def _detect_source_root():
    """
    Return the Ophion source-tree root if we can locate it, otherwise None.

    Detection strategy (in order):
      1. If meson.build exists in the directory above tools/, we are running
         from the source tree (e.g. python3 tools/setup.py).
      2. If meson.build exists in the current working directory, the user
         ran the script as 'python3 setup.py' from inside tools/ but cwd
         is the source root.
      3. Otherwise we're likely running from an installed location and there
         is no source tree.
    """
    this_dir = os.path.dirname(os.path.abspath(__file__))

    # Case 1: tools/ directory inside source root
    candidate = os.path.dirname(this_dir)
    if os.path.exists(os.path.join(candidate, "meson.build")):
        return candidate

    # Case 2: script copied / symlinked somewhere, cwd is source root
    cwd = os.getcwd()
    if os.path.exists(os.path.join(cwd, "meson.build")):
        return cwd

    return None


def _get_local_ips():
    """
    Return a list of (interface, address, family) tuples for all usable
    local IP addresses.  Tries several methods in order:

      1. ``netifaces`` third-party library (most accurate)
      2. ``ip addr show`` (Linux)
      3. ``ifconfig -a``  (BSD / macOS)
      4. ``socket.gethostbyname_ex`` fallback (always works, less detail)
    """
    results = []

    # --- Method 1: netifaces ------------------------------------------------
    try:
        import netifaces  # type: ignore
        for iface in netifaces.interfaces():
            addrs = netifaces.ifaddresses(iface)
            for fam, fam_addrs in addrs.items():
                for a in fam_addrs:
                    addr = a.get("addr", "")
                    if not addr or addr.startswith("fe80"):  # skip link-local
                        continue
                    if fam == netifaces.AF_INET:
                        results.append((iface, addr, "IPv4"))
                    elif fam == netifaces.AF_INET6:
                        # strip scope id (%eth0)
                        addr = addr.split("%")[0]
                        results.append((iface, addr, "IPv6"))
        if results:
            return results
    except ImportError:
        pass
    except Exception:
        pass

    # --- Method 2: ip addr show (Linux) ------------------------------------
    ip_bin = shutil.which("ip")
    if ip_bin:
        try:
            r = subprocess.run([ip_bin, "addr", "show"],
                               capture_output=True, text=True)
            iface = "?"
            for line in r.stdout.splitlines():
                m_iface = re.match(r'^\d+:\s+(\S+):', line)
                if m_iface:
                    iface = m_iface.group(1).rstrip(":")
                m4 = re.search(r'inet\s+([\d.]+)/', line)
                if m4:
                    addr = m4.group(1)
                    results.append((iface, addr, "IPv4"))
                m6 = re.search(r'inet6\s+([0-9a-f:]+)/', line)
                if m6:
                    addr = m6.group(1)
                    if not addr.startswith("fe80"):
                        results.append((iface, addr, "IPv6"))
            if results:
                return results
        except Exception:
            pass

    # --- Method 3: ifconfig -a (BSD / macOS) --------------------------------
    ifc_bin = shutil.which("ifconfig")
    if ifc_bin:
        try:
            r = subprocess.run([ifc_bin, "-a"], capture_output=True, text=True)
            iface = "?"
            for line in r.stdout.splitlines():
                m_iface = re.match(r'^(\S+):', line)
                if m_iface:
                    iface = m_iface.group(1)
                m4 = re.search(r'inet\s+([\d.]+)', line)
                if m4:
                    results.append((iface, m4.group(1), "IPv4"))
                m6 = re.search(r'inet6\s+([0-9a-f:]+)', line)
                if m6:
                    addr = m6.group(1).split("%")[0]
                    if not addr.startswith("fe80"):
                        results.append((iface, addr, "IPv6"))
            if results:
                return results
        except Exception:
            pass

    # --- Method 4: socket fallback ------------------------------------------
    try:
        import socket as _socket
        hostname = _socket.gethostname()
        for ai in _socket.getaddrinfo(hostname, None):
            fam  = ai[0]
            addr = ai[4][0]
            if fam == _socket.AF_INET:
                results.append(("host", addr, "IPv4"))
            elif fam == _socket.AF_INET6 and not addr.startswith("fe80"):
                results.append(("host", addr.split("%")[0], "IPv6"))
    except Exception:
        pass

    # Deduplicate while preserving order
    seen = set()
    deduped = []
    for item in results:
        key = item[1]
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped


def _prompt_bind_address(prompt_label="Bind to IP address"):
    """
    Detect local IPs and ask the user which address(es) to bind a listener to.

    Returns:
        list — each element is either a str (specific address) or None (all
               interfaces).  Always contains at least one entry.  Choosing 0
               returns [None].  Multiple choices return one entry per address.
    """
    ips = _get_local_ips()

    print()
    info("Select IP address(es) to bind this listener to.")
    info("  Enter one number, or multiple space-separated numbers (e.g. 1 3).")
    print(f"  {'#':<4}  {'Interface':<14}  {'Address':<42}  Family")
    print(f"  {'─'*4}  {'─'*14}  {'─'*42}  {'─'*6}")
    print(f"  {'0':<4}  {'(all)':<14}  {'0.0.0.0 / ::':<42}  any   — listen on every interface")

    for i, (iface, addr, fam) in enumerate(ips, 1):
        label = f"  {i:<4}  {iface:<14}  {addr:<42}  {fam}"
        # Highlight non-loopback addresses
        if addr not in ("127.0.0.1", "::1"):
            label = _green(label)
        print(label)

    # Always allow manual entry
    manual_idx = len(ips) + 1
    print(f"  {manual_idx:<4}  {'(manual)':<14}  {'enter an IP address':<42}")
    print()

    raw = prompt(prompt_label, default="0").replace(",", " ")
    tokens = raw.split()
    if not tokens:
        tokens = ["0"]

    seen = set()
    result = []
    for tok in tokens:
        if tok in seen:
            continue
        seen.add(tok)
        if tok == "0":
            return [None]   # "all interfaces" supersedes everything
        if tok == str(manual_idx):
            manual_addr = prompt("IP address")
            result.append(manual_addr)
        else:
            try:
                _, addr, _ = ips[int(tok) - 1]
                result.append(addr)
            except (IndexError, ValueError):
                warn(f"Invalid choice '{tok}' — ignored.")

    return result if result else [None]


def _detect_install_root():
    """
    Return the installation prefix if we appear to be running from an
    installed location (e.g. /usr/local/bin/ophion-setup), otherwise None.
    """
    this_dir = os.path.dirname(os.path.abspath(__file__))
    # Installed layout: <prefix>/bin/ophion-setup, <prefix>/etc/ircd.conf
    candidate = os.path.dirname(this_dir)   # one level up from bin/
    if (os.path.isdir(os.path.join(candidate, "bin")) and
            os.path.isdir(os.path.join(candidate, "etc"))):
        return candidate
    return None


# ---------------------------------------------------------------------------
# Config parser
# ---------------------------------------------------------------------------

class IrcdConf:
    def __init__(self, path):
        self.path = path
        if os.path.exists(path):
            with open(path) as f:
                self.text = f.read()
        else:
            self.text = ""

    def _get_block(self, block_type, name=None):
        if name:
            pat = re.compile(
                rf'{block_type}\s+"?{re.escape(name)}"?\s*\{{([^}}]*)\}}',
                re.DOTALL | re.IGNORECASE
            )
        else:
            pat = re.compile(
                rf'{block_type}\s*\{{([^}}]*)\}}',
                re.DOTALL | re.IGNORECASE
            )
        m = pat.search(self.text)
        return m.group(0) if m else None

    def _upsert_key_in_block(self, block, key, value):
        pat = re.compile(rf'(\s*{re.escape(key)}\s*=\s*)[^;]*;', re.IGNORECASE)
        if pat.search(block):
            return pat.sub(rf'\g<1>{value};', block)
        return block.rstrip().rstrip('}').rstrip() + f'\n\t{key} = {value};\n' + '}'

    # ---- serverinfo -------------------------------------------------------

    def upsert_serverinfo(self, name=None, description=None,
                          network_name=None, nicklen=None,
                          default_max_clients=None,
                          vhost=None, vhost6=None):
        block = self._get_block("serverinfo")
        if not block:
            block = 'serverinfo {\n}'
            self.text += '\n' + block + ';\n'
        new = block
        if name:               new = self._upsert_key_in_block(new, 'name',                f'"{name}"')
        if description:        new = self._upsert_key_in_block(new, 'description',        f'"{description}"')
        if network_name:       new = self._upsert_key_in_block(new, 'network_name',       f'"{network_name}"')
        if nicklen:            new = self._upsert_key_in_block(new, 'nicklen',            str(nicklen))
        if default_max_clients:
            new = self._upsert_key_in_block(new, 'default_max_clients', str(default_max_clients))
        if vhost:              new = self._upsert_key_in_block(new, 'vhost',              f'"{vhost}"')
        if vhost6:             new = self._upsert_key_in_block(new, 'vhost6',             f'"{vhost6}"')
        self.text = self.text.replace(block, new, 1)

    def upsert_serverinfo_tls(self, cert_path, key_path, dh_path=None, ssl_client_cert=False):
        block = self._get_block("serverinfo")
        if not block:
            return
        new = self._upsert_key_in_block(block, 'ssl_cert', f'"{cert_path}"')
        new = self._upsert_key_in_block(new,   'ssl_private_key', f'"{key_path}"')
        if dh_path and os.path.exists(dh_path):
            new = self._upsert_key_in_block(new, 'ssl_dh_params', f'"{dh_path}"')
        new = self._upsert_key_in_block(new, 'ssl_client_cert',
                                        'yes' if ssl_client_cert else 'no')
        self.text = self.text.replace(block, new, 1)

    # ---- listen -----------------------------------------------------------

    def upsert_listen(self, port, host=None, tls=False, proxy=False,
                      wsock=False, ssl_cert=None, ssl_key=None, sni_name=None,
                      motd_file=None):
        """
        Add a listen{} block for *port* if one does not already exist.

        *host* — if set, a ``host = "<addr>";`` line is added so the
        listener binds to that specific IP only.  None means all interfaces.
        """
        # Avoid duplicating a matching block (match on port ± proxy flag)
        if proxy:
            already = re.search(
                rf'port\s*=\s*{port}\s*;[^}}]*proxy\s*=\s*yes',
                self.text, re.DOTALL | re.IGNORECASE)
        else:
            already = re.search(rf'port\s*=\s*{port}\s*;', self.text)
        if already:
            return
        lines = [f'\tsslport = {port};' if tls else f'\tport = {port};']
        if host:      lines.append(f'\thost = "{host}";')
        if proxy:     lines.append('\tproxy = yes;')
        if wsock:     lines.append('\twsock = yes;')
        if ssl_cert:  lines.append(f'\tssl_cert = "{ssl_cert}";')
        if ssl_key:   lines.append(f'\tssl_key = "{ssl_key}";')
        if sni_name:  lines.append(f'\tsni_name = "{sni_name}";')
        if motd_file: lines.append(f'\tmotd_file = "{motd_file}";')
        body = '\n'.join(lines)
        self.text += f'\nlisten {{\n{body}\n}};\n'

    def upsert_proxy_trusted(self, cidrs):
        """Replace or add the proxy_trusted {} block with *cidrs*."""
        self.text = re.sub(
            r'proxy_trusted\s*\{[^}]*\};?\s*', '',
            self.text, flags=re.DOTALL | re.IGNORECASE
        )
        if cidrs:
            ip_lines = ''.join(f'\n\tip = "{c}";' for c in cidrs)
            self.text += f'\nproxy_trusted {{{ip_lines}\n}};\n'

    # ---- classes + auth ---------------------------------------------------

    def upsert_class(self, name, ping_time="5 minutes",
                     max_number=4096, sendq="1 megabyte", number_per_ip=10):
        if self._get_block("class", name):
            return
        self.text += (
            f'\nclass "{name}" {{\n'
            f'\tping_time = {ping_time};\n'
            f'\tnumber_per_ip = {number_per_ip};\n'
            f'\tmax_number = {max_number};\n'
            f'\tsendq = {sendq};\n'
            f'}};\n'
        )

    def upsert_auth(self):
        if not re.search(r'auth\s*\{', self.text, re.IGNORECASE):
            self.text += (
                '\nauth {\n'
                '\tuser = "*@*";\n'
                '\tclass = "users";\n'
                '};\n'
            )
            return
        # Auth block exists; fix a broken user mask (e.g. "@" missing the wildcard part)
        block = self._get_block("auth")
        if block and re.search(r'user\s*=\s*"@[^*][^"]*"', block, re.IGNORECASE):
            new = self._upsert_key_in_block(block, 'user', '"*@*"')
            self.text = self.text.replace(block, new, 1)

    # ---- modules ----------------------------------------------------------

    def upsert_modules(self, prefix):
        """Add a modules{} block pointing to the installed module paths."""
        if re.search(r'modules\s*\{', self.text, re.IGNORECASE):
            return
        mod_path = os.path.join(prefix, "lib", "ophion", "modules")
        autoload_path = os.path.join(mod_path, "autoload")
        self.text += (
            '\nmodules {\n'
            f'\tpath = "{mod_path}";\n'
            f'\tpath = "{autoload_path}";\n'
            '};\n'
        )

    # ---- general ----------------------------------------------------------

    def upsert_general_key(self, key, value):
        block = self._get_block("general")
        if not block:
            block = 'general {\n}'
            self.text += '\n' + block + ';\n'
        new = self._upsert_key_in_block(block, key, value)
        self.text = self.text.replace(block, new, 1)

    # ---- log --------------------------------------------------------------

    def upsert_log_key(self, key, value):
        block = self._get_block("log")
        if not block:
            block = 'log {\n}'
            self.text += '\n' + block + ';\n'
        new = self._upsert_key_in_block(block, key, f'"{value}"')
        self.text = self.text.replace(block, new, 1)

    # ---- admin ------------------------------------------------------------

    def upsert_admin(self, name=None, description=None, email=None):
        block = self._get_block("admin")
        if not block:
            block = 'admin {\n}'
            self.text += '\n' + block + ';\n'
        new = block
        if name:        new = self._upsert_key_in_block(new, 'name',        f'"{name}"')
        if description: new = self._upsert_key_in_block(new, 'description', f'"{description}"')
        if email:       new = self._upsert_key_in_block(new, 'email',       f'"{email}"')
        self.text = self.text.replace(block, new, 1)

    # ---- STS (Strict Transport Security / IRCv3) --------------------------

    def upsert_sts(self, enabled=None, port=None, duration=None, preload=None):
        """Write or update the sts{} block (IRCv3 Strict Transport Security).

        enabled  — activate STS (yes/no)
        port     — TLS port to redirect plaintext clients to
        duration — client-side STS cache duration in seconds
        preload  — include this server in STS preload lists (yes/no)
        """
        block = self._get_block("sts")
        if not block:
            block = 'sts {\n}'
            self.text += '\n' + block + ';\n'
        new = block
        if enabled is not None:
            new = self._upsert_key_in_block(new, 'enabled',  'yes' if enabled  else 'no')
        if port is not None:
            new = self._upsert_key_in_block(new, 'port',     str(port))
        if duration is not None:
            new = self._upsert_key_in_block(new, 'duration', str(duration))
        if preload is not None:
            new = self._upsert_key_in_block(new, 'preload',  'yes' if preload  else 'no')
        self.text = self.text.replace(block, new, 1)

    # ---- serverhide -------------------------------------------------------

    def upsert_serverhide(self, flatten_links=None, links_delay=None,
                          hidden=None, disable_hidden=None):
        """Write or update the serverhide{} block."""
        block = self._get_block("serverhide")
        if not block:
            block = 'serverhide {\n}'
            self.text += '\n' + block + ';\n'
        new = block
        if flatten_links is not None:
            new = self._upsert_key_in_block(new, 'flatten_links',
                                            'yes' if flatten_links   else 'no')
        if links_delay is not None:
            new = self._upsert_key_in_block(new, 'links_delay',  str(links_delay))
        if hidden is not None:
            new = self._upsert_key_in_block(new, 'hidden',
                                            'yes' if hidden          else 'no')
        if disable_hidden is not None:
            new = self._upsert_key_in_block(new, 'disable_hidden',
                                            'yes' if disable_hidden  else 'no')
        self.text = self.text.replace(block, new, 1)

    # ---- module loading ---------------------------------------------------

    def ensure_loadmodule(self, module_name):
        """Add 'loadmodule "<module_name>";' if not already present."""
        pattern = re.compile(
            r'loadmodule\s+"' + re.escape(module_name) + r'"\s*;',
            re.IGNORECASE
        )
        if pattern.search(self.text):
            return  # already loaded
        self.text += f'\nloadmodule "{module_name}";\n'

    def remove_loadmodule(self, module_name):
        """Remove 'loadmodule "<module_name>";' from config (no-op if absent)."""
        self.text = re.sub(
            r'\nloadmodule\s+"' + re.escape(module_name) + r'"\s*;\n?',
            '\n', self.text, flags=re.IGNORECASE
        )

    def list_python_modules(self):
        """Return list of .py module names currently in loadmodule directives."""
        return re.findall(
            r'loadmodule\s+"([^"]+\.py)"\s*;',
            self.text, re.IGNORECASE
        )

    # ---- operators --------------------------------------------------------

    def list_operators(self):
        return re.findall(r'operator\s+"([^"]+)"', self.text, re.IGNORECASE)

    def add_operator(self, name, password_or_hash, user_mask,
                     privset, cls="opers", is_encrypted=True,
                     certfp=None, certfp_only=False):
        self.remove_operator(name)
        enc_comment = "" if is_encrypted else "\t/* password is stored in plaintext */\n"
        if certfp_only:
            # No password — authenticate by TLS certificate fingerprint alone.
            # flags = certfp_only is required for SASL EXTERNAL to find this block.
            fp_line = f'\tfingerprint = "{certfp}";\n' if certfp else ""
            auth_lines = fp_line + '\tflags = certfp_only;\n'
        else:
            auth_lines = f'\tpassword = "{password_or_hash}";\n'
            if certfp:
                auth_lines += f'\tfingerprint = "{certfp}";\n'
        self.text += (
            f'\n/* {name} — added {datetime.date.today()} */\n'
            f'operator "{name}" {{\n'
            f'\tuser = "{user_mask}";\n'
            f'{enc_comment}'
            f'{auth_lines}'
            f'\tprivset = "{privset}";\n'
            f'}};\n'
        )

    def remove_operator(self, name):
        self.text = re.sub(
            rf'(?:/\*[^*]*\*/\s*)?operator\s+"{re.escape(name)}"\s*\{{[^}}]*\}};?\s*',
            '', self.text, flags=re.DOTALL | re.IGNORECASE
        )

    def list_privsets(self):
        return re.findall(r'privset\s+"([^"]+)"', self.text, re.IGNORECASE)

    def add_privset(self, name, privs):
        self.remove_privset(name)
        self.text += f'\nprivset "{name}" {{\n\tprivs = {privs};\n}};\n'

    def remove_privset(self, name):
        self.text = re.sub(
            rf'privset\s+"{re.escape(name)}"\s*\{{[^}}]*\}};?\s*',
            '', self.text, flags=re.DOTALL | re.IGNORECASE
        )

    # ---- server links -----------------------------------------------------

    def list_servers(self):
        return re.findall(r'connect\s+"([^"]+)"', self.text, re.IGNORECASE)

    def add_server(self, name, host, send_password, accept_password,
                   port=6667, hub_mask="*", cls="server",
                   flags="encrypted, topicburst",
                   certfp=None,
                   send_is_plain=False, accept_is_plain=False):
        self.remove_server(name)
        certfp_line = f'\tfingerprint = "{certfp}";\n' if certfp else ""
        plain_note  = (
            "\t/* WARNING: plaintext password — only for trusted internal links */\n"
            if send_is_plain or accept_is_plain else ""
        )
        self.text += (
            f'\n/* Server link: {name} — added {datetime.date.today()} */\n'
            f'connect "{name}" {{\n'
            f'\thost = "{host}";\n'
            f'{plain_note}'
            f'\tsend_password = "{send_password}";\n'
            f'\taccept_password = "{accept_password}";\n'
            f'{certfp_line}'
            f'\tport = {port};\n'
            f'\thub_mask = "{hub_mask}";\n'
            f'\tclass = "{cls}";\n'
            f'\tflags = {flags};\n'
            f'}};\n'
        )

    def remove_server(self, name):
        self.text = re.sub(
            rf'(?:/\*[^*]*\*/\s*)?connect\s+"{re.escape(name)}"\s*\{{[^}}]*\}};?\s*',
            '', self.text, flags=re.DOTALL | re.IGNORECASE
        )

    # ---- channel ----------------------------------------------------------

    def upsert_channel(self, max_bans=None, max_bans_large=None,
                       max_chans_per_user=None, max_chans_per_user_large=None,
                       max_prop=None, max_access=None, max_listx=None,
                       use_except=None, use_invex=None, use_forward=None,
                       use_knock=None, knock_delay=None, knock_delay_channel=None,
                       autochanmodes=None, only_ascii_channels=None,
                       disable_local_channels=None, displayed_usercount=None):
        block = self._get_block("channel")
        if not block:
            block = 'channel {\n}'
            self.text += '\n' + block + ';\n'
        new = block
        if max_bans is not None:
            new = self._upsert_key_in_block(new, 'max_bans', str(max_bans))
        if max_bans_large is not None:
            new = self._upsert_key_in_block(new, 'max_bans_large', str(max_bans_large))
        if max_chans_per_user is not None:
            new = self._upsert_key_in_block(new, 'max_chans_per_user', str(max_chans_per_user))
        if max_chans_per_user_large is not None:
            new = self._upsert_key_in_block(new, 'max_chans_per_user_large',
                                            str(max_chans_per_user_large))
        if max_prop is not None:
            new = self._upsert_key_in_block(new, 'max_prop', str(max_prop))
        if max_access is not None:
            new = self._upsert_key_in_block(new, 'max_access', str(max_access))
        if max_listx is not None:
            new = self._upsert_key_in_block(new, 'max_listx', str(max_listx))
        if use_except is not None:
            new = self._upsert_key_in_block(new, 'use_except',
                                            'yes' if use_except else 'no')
        if use_invex is not None:
            new = self._upsert_key_in_block(new, 'use_invex',
                                            'yes' if use_invex else 'no')
        if use_forward is not None:
            new = self._upsert_key_in_block(new, 'use_forward',
                                            'yes' if use_forward else 'no')
        if use_knock is not None:
            new = self._upsert_key_in_block(new, 'use_knock',
                                            'yes' if use_knock else 'no')
        if knock_delay is not None:
            new = self._upsert_key_in_block(new, 'knock_delay', str(knock_delay))
        if knock_delay_channel is not None:
            new = self._upsert_key_in_block(new, 'knock_delay_channel', str(knock_delay_channel))
        if autochanmodes is not None:
            new = self._upsert_key_in_block(new, 'autochanmodes', f'"{autochanmodes}"')
        if only_ascii_channels is not None:
            new = self._upsert_key_in_block(new, 'only_ascii_channels',
                                            'yes' if only_ascii_channels else 'no')
        if disable_local_channels is not None:
            new = self._upsert_key_in_block(new, 'disable_local_channels',
                                            'yes' if disable_local_channels else 'no')
        if displayed_usercount is not None:
            new = self._upsert_key_in_block(new, 'displayed_usercount',
                                            str(displayed_usercount))
        self.text = self.text.replace(block, new, 1)

    # ---- services ---------------------------------------------------------

    def upsert_services(self, enabled=None, hub=None, db_path=None,
                        nick_expire_days=None, chan_expire_days=None,
                        enforce_delay_secs=None, maxnicks=None,
                        maxmemos=None, registration_open=None):
        block = self._get_block("services")
        if not block:
            block = 'services {\n}'
            self.text += '\n' + block + ';\n'
        new = block
        if enabled is not None:
            new = self._upsert_key_in_block(new, 'enabled', 'yes' if enabled else 'no')
        if hub is not None:
            new = self._upsert_key_in_block(new, 'hub', 'yes' if hub else 'no')
        if db_path is not None:
            new = self._upsert_key_in_block(new, 'db_path', f'"{db_path}"')
        if nick_expire_days is not None:
            new = self._upsert_key_in_block(new, 'nick_expire_days', str(nick_expire_days))
        if chan_expire_days is not None:
            new = self._upsert_key_in_block(new, 'chan_expire_days', str(chan_expire_days))
        if enforce_delay_secs is not None:
            new = self._upsert_key_in_block(new, 'enforce_delay_secs', str(enforce_delay_secs))
        if maxnicks is not None:
            new = self._upsert_key_in_block(new, 'maxnicks', str(maxnicks))
        if maxmemos is not None:
            new = self._upsert_key_in_block(new, 'maxmemos', str(maxmemos))
        if registration_open is not None:
            new = self._upsert_key_in_block(new, 'registration_open',
                                            'yes' if registration_open else 'no')
        self.text = self.text.replace(block, new, 1)

    # ---- discord ----------------------------------------------------------

    def upsert_discord(self, enabled=None, token=None, guild_id=None,
                       channel_maps=None):
        """Write or update the discord{} block.

        channel_maps is a list of strings like "#general=987654321098765432".
        Pass an empty list to clear all mappings.
        """
        block = self._get_block("discord")
        if not block:
            block = 'discord {\n}'
            self.text += '\n' + block + ';\n'
        new = block
        if enabled is not None:
            new = self._upsert_key_in_block(new, 'enabled', 'yes' if enabled else 'no')
        if token is not None:
            new = self._upsert_key_in_block(new, 'token', f'"{token}"')
        if guild_id is not None:
            new = self._upsert_key_in_block(new, 'guild_id', f'"{guild_id}"')
        if channel_maps is not None:
            # Strip all existing channel_map lines and re-append the new set.
            new = re.sub(r'\s*channel_map\s*=[^;]*;\n?', '', new)
            for cm in channel_maps:
                new = new.rstrip().rstrip('}').rstrip() + f'\n\tchannel_map = "{cm}";\n' + '}'
        self.text = self.text.replace(block, new, 1)

    def get_discord(self):
        """Return a dict of current discord{} settings, or None if no block."""
        block = self._get_block("discord")
        if not block:
            return None
        result = {}
        for key in ('enabled', 'token', 'guild_id'):
            m = re.search(rf'{key}\s*=\s*"?([^";]+)"?\s*;', block, re.IGNORECASE)
            if m:
                result[key] = m.group(1).strip()
        result['channel_maps'] = re.findall(
            r'channel_map\s*=\s*"([^"]+)"\s*;', block, re.IGNORECASE)
        return result

    # ---- geoip ------------------------------------------------------------

    def upsert_geoip(self, country_db=None, asn_db=None, city_db=None):
        """Write or update the geoip{} block.

        Pass None to leave a field unchanged; pass an empty string '' to
        remove a previously configured path (falling back to auto-detection).
        """
        block = self._get_block("geoip")
        if not block:
            block = 'geoip {\n}'
            self.text += '\n' + block + ';\n'
        new = block
        for field, val in (
            ('country_db', country_db),
            ('asn_db',     asn_db),
            ('city_db',    city_db),
        ):
            if val is None:
                continue
            if val == '':
                # Remove the line entirely (fall back to auto-detection)
                new = re.sub(rf'\s*{field}\s*=[^;]*;\n?', '', new)
            else:
                new = self._upsert_key_in_block(new, field, f'"{val}"')
        self.text = self.text.replace(block, new, 1)

    def get_geoip(self):
        """Return a dict of current geoip{} settings, or None if no block."""
        block = self._get_block("geoip")
        if not block:
            return None
        result = {}
        for key in ('country_db', 'asn_db', 'city_db'):
            m = re.search(rf'{key}\s*=\s*"([^"]+)"\s*;', block, re.IGNORECASE)
            result[key] = m.group(1) if m else ''
        return result

    # ---- news bot (m_news.py) ---------------------------------------------

    def upsert_newsd(self, **kwargs):
        """Write or update the m_news.py comment marker in ircd.conf.

        The in-process news bot has no separate config file; its CONF dict
        lives at the top of python_modules/m_news.py.  This method stores a
        commented note in ircd.conf purely for discoverability.

        Supported kwargs: conf_path (informational path, not used at runtime)
        """
        marker = "# newsd config:"
        conf_path = kwargs.get("conf_path", "")
        line = f"{marker} {conf_path}" if conf_path else marker
        # Replace any existing marker
        if re.search(r'# newsd config:', self.text):
            self.text = re.sub(r'# newsd config:[^\n]*', line, self.text)
        else:
            self.text += f'\n{line}\n'

    def get_newsd(self):
        """Return dict with 'conf_path' if a newsd comment marker is present."""
        m = re.search(r'# newsd config:\s*(.*)', self.text)
        if not m:
            return None
        return {'conf_path': m.group(1).strip()}

    # ---- spamfilter -------------------------------------------------------

    def list_spamfilter_rules(self):
        """Return a list of dicts, one per spamfilter rule block (has 'match')."""
        rules = []
        for content in re.findall(
                r'spamfilter\s*\{([^}]*)\}', self.text,
                re.IGNORECASE | re.DOTALL):
            m = re.search(r'match\s*=\s*"([^"]*)"', content, re.IGNORECASE)
            if not m:
                continue
            rule = {'match': m.group(1)}
            for key in ('type', 'target', 'action'):
                km = re.search(rf'{key}\s*=\s*(\w+)\s*;', content, re.IGNORECASE)
                rule[key] = km.group(1) if km else ''
            rm = re.search(r'reason\s*=\s*"([^"]*)"', content, re.IGNORECASE)
            rule['reason'] = rm.group(1) if rm else ''
            sm = re.search(r'score\s*=\s*(\d+)\s*;', content, re.IGNORECASE)
            rule['score'] = sm.group(1) if sm else '100'
            rules.append(rule)
        return rules

    def get_spamfilter_settings(self):
        """Return the global spamfilter settings dict, or None if not set."""
        for content in re.findall(
                r'spamfilter\s*\{([^}]*)\}', self.text,
                re.IGNORECASE | re.DOTALL):
            if re.search(r'match\s*=', content, re.IGNORECASE):
                continue   # rule block — skip
            result = {}
            m = re.search(r'threshold\s*=\s*(\d+)\s*;', content, re.IGNORECASE)
            result['threshold'] = int(m.group(1)) if m else 100
            for key, default in (('exempt_opers', 'yes'),
                                  ('exempt_registered', 'no')):
                m = re.search(rf'{key}\s*=\s*(yes|no)\s*;', content, re.IGNORECASE)
                result[key] = m.group(1) if m else default
            return result
        return None

    def upsert_spamfilter_settings(self, threshold=100, exempt_opers=True,
                                   exempt_registered=False):
        """Replace the settings-only spamfilter{} block (or append if absent)."""
        eo = 'yes' if exempt_opers else 'no'
        er = 'yes' if exempt_registered else 'no'
        new_block = (
            'spamfilter {\n'
            f'\tthreshold         = {threshold};\n'
            f'\texempt_opers      = {eo};\n'
            f'\texempt_registered = {er};\n'
            '};'
        )
        replaced = [False]

        def _replace(m):
            if re.search(r'match\s*=', m.group(1), re.IGNORECASE):
                return m.group(0)   # preserve rule blocks
            replaced[0] = True
            return new_block

        self.text = re.sub(
            r'spamfilter\s*\{([^}]*)\}\s*;?', _replace,
            self.text, flags=re.IGNORECASE | re.DOTALL)
        if not replaced[0]:
            self.text += '\n' + new_block + '\n'

    def add_spamfilter_rule(self, match, type_='glob', target='all',
                            action='block', reason='', score=100):
        """Append a new spamfilter rule block to the config."""
        lines = ['spamfilter {',
                 f'\tmatch  = "{match}";',
                 f'\ttype   = {type_};',
                 f'\ttarget = {target};',
                 f'\taction = {action};']
        if reason:
            lines.append(f'\treason = "{reason}";')
        lines += [f'\tscore  = {score};', '};']
        self.text += '\n' + '\n'.join(lines) + '\n'

    def remove_spamfilter_rule(self, match):
        """Remove all spamfilter rule blocks whose match value equals match.
        Returns the number of blocks removed."""
        pat = re.compile(
            r'spamfilter\s*\{[^}]*match\s*=\s*"' + re.escape(match) + r'"[^}]*\}\s*;?\n?',
            re.IGNORECASE | re.DOTALL)
        count = len(pat.findall(self.text))
        self.text = pat.sub('', self.text)
        return count

    # ---- shared helpers ---------------------------------------------------

    def _list_conf_blocks(self, pattern, keys, required_key):
        """Parse config blocks matching pattern; extract fields in keys;
        return only blocks that contain required_key."""
        results = []
        for m in re.finditer(pattern, self.text, re.IGNORECASE | re.DOTALL):
            body = m.group(1)
            d = {}
            for key in keys:
                km = re.search(rf'{key}\s*=\s*"?([^";]+)"?\s*;', body, re.IGNORECASE)
                if km:
                    d[key] = km.group(1).strip()
            if required_key in d:
                results.append(d)
        return results

    def _remove_conf_block(self, block_pattern, field_name, field_value):
        """Remove all config blocks matching block_pattern whose field_name
        equals field_value.  Returns the number of blocks removed."""
        pat = re.compile(
            block_pattern + r'[^}]*' + field_name + r'\s*=\s*"'
            + re.escape(field_value) + r'"[^}]*\}\s*;?\n?',
            re.IGNORECASE | re.DOTALL)
        count = len(pat.findall(self.text))
        self.text = pat.sub('', self.text)
        return count

    # ---- dnsbl ------------------------------------------------------------

    def list_dnsbl_blocks(self):
        """Return a list of dicts, one per dnsbl{} block."""
        return self._list_conf_blocks(
            r'(?:dnsbl|blacklist)\s*\{([^}]*)\}',
            ('host', 'type', 'matches', 'reject_reason',
             'action', 'duration', 'log', 'enabled'),
            'host')

    def add_dnsbl_block(self, host, type_='ipv4', matches=None,
                        reject_reason='', action='reject',
                        duration=None, log=True, enabled=True):
        """Append a new dnsbl{} block."""
        lines = ['dnsbl {',
                 f'\thost = "{host}";',
                 f'\ttype = {type_};']
        if matches:
            m_str = ', '.join(f'"{v}"' for v in matches)
            lines.append(f'\tmatches = {m_str};')
        lines.append(f'\treject_reason = "{reject_reason}";')
        lines.append(f'\taction = {action};')
        if duration:
            lines.append(f'\tduration = {duration};')
        lines.append(f'\tlog = {"yes" if log else "no"};')
        lines.append(f'\tenabled = {"yes" if enabled else "no"};')
        lines.append('};')
        self.text += '\n' + '\n'.join(lines) + '\n'

    def remove_dnsbl_block(self, host):
        """Remove the dnsbl{} block with the given host. Returns count removed."""
        return self._remove_conf_block(r'(?:dnsbl|blacklist)\s*\{', 'host', host)

    # ---- iplist -----------------------------------------------------------

    def list_iplist_blocks(self):
        """Return a list of dicts, one per iplist{} block."""
        return self._list_conf_blocks(
            r'iplist\s*\{([^}]*)\}',
            ('url', 'name', 'reject_reason', 'action',
             'duration', 'refresh', 'log', 'enabled'),
            'url')

    def add_iplist_block(self, url, name='', reject_reason='',
                         action='reject', duration=None, refresh=3600,
                         log=True, enabled=True):
        """Append a new iplist{} block."""
        lines = ['iplist {',
                 f'\turl = "{url}";']
        if name:
            lines.append(f'\tname = "{name}";')
        lines.append(f'\treject_reason = "{reject_reason}";')
        lines.append(f'\taction = {action};')
        if duration:
            lines.append(f'\tduration = {duration};')
        lines.append(f'\trefresh = {refresh};')
        lines.append(f'\tlog = {"yes" if log else "no"};')
        lines.append(f'\tenabled = {"yes" if enabled else "no"};')
        lines.append('};')
        self.text += '\n' + '\n'.join(lines) + '\n'

    def remove_iplist_block(self, url):
        """Remove the iplist{} block with the given URL. Returns count removed."""
        return self._remove_conf_block(r'iplist\s*\{', 'url', url)

    # ---- persistence ------------------------------------------------------

    def save(self, backup=True):
        if backup and os.path.exists(self.path):
            bak = self.path + ".bak." + datetime.datetime.now().strftime("%Y%m%d%H%M%S")
            shutil.copy2(self.path, bak)
            ok(f"Backup written to {bak}")
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with open(self.path, "w") as f:
            f.write(self.text)
        ok(f"Configuration saved to {self.path}")


# ---------------------------------------------------------------------------
# Setup menus
# ---------------------------------------------------------------------------

def menu_serverinfo(conf, mode):
    section("Server Information")
    info("Server name: dotted (irc.example.net) or short dotless (ircxserver01).")

    cur_block = conf._get_block("serverinfo") or ""
    _m        = re.search(r'name\s*=\s*"([^"]+)"', cur_block)
    cur_name  = _m.group(1) if _m else "irc.example.net"
    name = prompt("Server name", default=cur_name)
    desc = net = nicklen = max_clients = vhost = vhost6 = None
    if mode in ("intermediate", "advanced"):
        desc = prompt("Description", default="Ophion IRC Server")
        net  = prompt("Network name", default="IRCXNet")
    if mode == "advanced":
        nicklen     = prompt_int("Max nick length", default=30, min_val=9, max_val=31)
        max_clients = prompt_int("Max clients", default=4096, min_val=1)
        subsection("Outbound Bind Addresses (server links)")
        info("vhost / vhost6 — local IP to bind when connecting outbound to server links.")
        info("Leave blank to let the OS choose (usual for single-homed servers).")
        _v  = prompt("Outbound IPv4 bind address (blank = OS default)", default="")
        _v6 = prompt("Outbound IPv6 bind address (blank = OS default)", default="")
        vhost  = _v  or None
        vhost6 = _v6 or None
    conf.upsert_serverinfo(name=name, description=desc, network_name=net,
                           nicklen=nicklen, default_max_clients=max_clients,
                           vhost=vhost, vhost6=vhost6)
    ok(f"Server name: '{name}'")


def menu_admin(conf, mode):
    section("Server Administrator Contact")
    info("Shown in /ADMIN replies.  All fields are optional but recommended.")

    cur = conf._get_block("admin") or ""
    _m = re.search(r'name\s*=\s*"([^"]+)"',        cur); cur_name  = _m.group(1) if _m else ""
    _m = re.search(r'description\s*=\s*"([^"]+)"', cur); cur_desc  = _m.group(1) if _m else ""
    _m = re.search(r'email\s*=\s*"([^"]+)"',        cur); cur_email = _m.group(1) if _m else ""

    name  = prompt("Admin name",       default=cur_name  or "Server Admin")
    desc  = prompt("Admin title/role", default=cur_desc  or "IRC Administrator")
    email = prompt("Contact email",    default=cur_email or "admin@example.net")

    conf.upsert_admin(name=name, description=desc, email=email)
    ok("Admin block updated")


def menu_security(conf, mode):
    section("Security & Privacy Settings")

    subsection("Certificate Fingerprint")
    info("certfp_method — hash algorithm used for TLS certificate fingerprints.")
    info("  spki_sha512 hashes only the public key, so fingerprints survive cert renewal.")
    certfp_method = prompt(
        "certfp_method",
        default="spki_sha512",
        choices=["spki_sha512", "spki_sha256", "cert_sha512", "cert_sha256", "cert_sha1"],
    )
    conf.upsert_general_key("certfp_method", f'"{certfp_method}"')

    info("")
    info("certfp_in_whois — who may see a user's TLS certificate fingerprint in /WHOIS.")
    certfp_whois = prompt(
        "certfp_in_whois",
        default="self",
        choices=["all", "self", "opers", "none"],
    )
    conf.upsert_general_key("certfp_in_whois", f'"{certfp_whois}"')

    subsection("WHOIS Privacy")
    conf.upsert_general_key(
        "hide_opers_in_whois",
        "yes" if prompt_yn(
            "hide_opers_in_whois — hide IRC operator status from non-opers?",
            default="no") else "no"
    )
    conf.upsert_general_key(
        "use_whois_actually",
        "yes" if prompt_yn(
            "use_whois_actually — show real IP to opers in /WHOIS?",
            default="yes") else "no"
    )

    subsection("Connection Security")
    conf.upsert_general_key(
        "ping_cookie",
        "yes" if prompt_yn(
            "ping_cookie — require exact PING cookie response (blocks some bots)?",
            default="no") else "no"
    )
    conf.upsert_general_key(
        "failed_oper_notice",
        "yes" if prompt_yn(
            "failed_oper_notice — alert opers when OPER authentication fails?",
            default="yes") else "no"
    )
    conf.upsert_general_key(
        "hide_error_messages",
        "yes" if prompt_yn(
            "hide_error_messages — hide server error detail from users?",
            default="yes") else "no"
    )

    if mode in ("intermediate", "advanced"):
        subsection("Nick Flood Protection")
        info("Limits how quickly users may change nicks within a time window.")
        if prompt_yn("Enable anti_nick_flood?", default="yes"):
            conf.upsert_general_key("anti_nick_flood", "yes")
            conf.upsert_general_key("max_nick_changes",
                str(prompt_int("max_nick_changes (changes allowed per window)", default=5, min_val=1)))
            conf.upsert_general_key("max_nick_time",
                str(prompt_int("max_nick_time (window length, seconds)", default=20, min_val=1)))
        else:
            conf.upsert_general_key("anti_nick_flood", "no")

        subsection("Connection Throttle")
        info("Limits new connections from one IP to throttle_count per throttle_duration seconds.")
        if prompt_yn("Configure connection throttle?", default="yes"):
            conf.upsert_general_key("throttle_count",
                str(prompt_int("throttle_count (connections per period)", default=4, min_val=1)))
            conf.upsert_general_key("throttle_duration",
                str(prompt_int("throttle_duration (seconds)", default=10, min_val=1)))

        subsection("Reject Cache")
        info("Caches banned/rejected IPs so repeated reconnects are dropped instantly.")
        conf.upsert_general_key("reject_after_count",
            str(prompt_int("reject_after_count (bans before caching the IP)", default=5, min_val=1)))
        conf.upsert_general_key("reject_ban_time",
            str(prompt_int("reject_ban_time (seconds, cached rejection window)", default=90, min_val=1)))
        conf.upsert_general_key("reject_duration",
            str(prompt_int("reject_duration (cache entry lifetime, seconds)", default=300, min_val=1)))

    if mode == "advanced":
        subsection("Oper / Admin WHOIS Strings")
        info("Text displayed next to a user's nick in /WHOIS when they are an oper or admin.")
        conf.upsert_general_key("default_operstring",
            '"' + prompt("default_operstring", default="is an IRC Operator") + '"')
        conf.upsert_general_key("default_adminstring",
            '"' + prompt("default_adminstring", default="is a Server Administrator") + '"')
        conf.upsert_general_key("servicestring",
            '"' + prompt("servicestring (shown for service bots)", default="is a Network Service") + '"')

        subsection("Nick Collision & RESV")
        info("FNC (Forced Nick Change) renames a colliding nick rather than killing it.")
        conf.upsert_general_key(
            "collision_fnc",
            "yes" if prompt_yn("collision_fnc — use FNC on nick collision instead of kill?",
                               default="yes") else "no"
        )
        conf.upsert_general_key(
            "resv_fnc",
            "yes" if prompt_yn("resv_fnc — use FNC when a RESV'd nick is taken?",
                               default="yes") else "no"
        )

        subsection("Message Flood Token Bucket (Advanced)")
        info("client_flood_max_lines   — max lines queued before dropping client ('Excess Flood').")
        info("client_flood_message_time — token cost per message (higher = stricter rate limit).")
        info("client_flood_message_num  — tokens drained per flood_recalc tick (per second).")
        conf.upsert_general_key("client_flood_max_lines",
            str(prompt_int("client_flood_max_lines",     default=20, min_val=5)))
        conf.upsert_general_key("client_flood_message_time",
            str(prompt_int("client_flood_message_time",  default=2,  min_val=0)))
        conf.upsert_general_key("client_flood_message_num",
            str(prompt_int("client_flood_message_num",   default=1,  min_val=1)))

    ok("Security & privacy settings saved")


def menu_serverhide(conf, mode):
    section("Server Hiding (/LINKS Privacy)")
    info("serverhide{} controls how much network routing information is revealed to users.")
    info("")
    info("flatten_links — show every server as a direct leaf of this hub in /LINKS.")
    info("  Hides the true hub/leaf topology from IRC clients.  Recommended for most networks.")

    flatten = prompt_yn("Enable flatten_links?", default="yes")
    conf.upsert_serverhide(flatten_links=flatten)

    if flatten:
        links_delay = prompt_int(
            "links_delay — seconds before a recently-split server disappears from /LINKS",
            default=300, min_val=0)
        conf.upsert_serverhide(links_delay=links_delay)

    hidden = prompt_yn(
        "hidden — hide this server entirely from /LINKS output?", default="no")
    conf.upsert_serverhide(hidden=hidden)

    if mode == "advanced":
        disable_hidden = prompt_yn(
            "disable_hidden — prevent linked servers from hiding themselves?", default="no")
        conf.upsert_serverhide(disable_hidden=disable_hidden)

    ok("Server hide settings saved")


def menu_sts(conf, mode):
    section("STS — Strict Transport Security (IRCv3)")
    info("STS tells IRC clients to always use TLS and never fall back to plaintext.")
    info("The client caches this policy for 'duration' seconds — even after disconnecting.")
    info("")
    info("Requirements: a valid TLS listener on the port set below, and a public domain.")
    info("  Avoid enabling STS with self-signed certs — clients may refuse to reconnect.")

    if not prompt_yn("Enable STS?", default="no"):
        conf.upsert_sts(enabled=False)
        info("STS disabled.")
        return

    tls_port = prompt_int("TLS port to redirect plaintext clients to", default=6697,
                          min_val=1, max_val=65535)
    duration  = prompt_int("STS cache duration (seconds; 86400=1 day, 2592000=30 days)",
                           default=2592000, min_val=0)
    preload   = prompt_yn("Include in STS preload lists? (only for established networks)",
                          default="no")

    conf.upsert_sts(enabled=True, port=tls_port, duration=duration, preload=preload)
    ok(f"STS enabled — port {tls_port}, duration {duration}s, preload={'yes' if preload else 'no'}")


def menu_listen(conf, mode):
    section("Listen Port(s)")
    info("This is the IRC port clients connect to.  Standard ports are:")
    info("  6667 — plain IRC (no encryption)")
    info("  6697 — TLS/SSL IRC (encrypted, recommended)")
    info("  8080 — WebSocket (for web-based IRC clients)")
    print()

    # Bind address(es)
    hosts = _prompt_bind_address("Bind address")
    hosts_desc = ", ".join(h or "all interfaces" for h in hosts)
    ok(f"Listeners will bind to: {hosts_desc}")

    port = prompt_int("Plain IRC port", default=6667, min_val=1, max_val=65535)
    for host in hosts:
        conf.upsert_listen(port, host=host, tls=False)
    ok(f"Plain port {port} added ({hosts_desc})")
    if mode != "simple":
        if prompt_yn("Add a TLS/SSL port?", default="no"):
            tls_port = prompt_int("TLS port", default=6697, min_val=1, max_val=65535)
            tls_hosts = hosts  # reuse the same bind address(es) by default
            if not prompt_yn(
                f"Bind TLS port to the same address(es) ({hosts_desc})?",
                default="yes"
            ):
                tls_hosts = _prompt_bind_address("Bind address for TLS port")
            for tls_host in tls_hosts:
                conf.upsert_listen(tls_port, host=tls_host, tls=True)
            tls_desc = ", ".join(h or "all interfaces" for h in tls_hosts)
            ok(f"TLS port {tls_port} added ({tls_desc})")

        print()
        info("A WebSocket listener lets web-based IRC clients (The Lounge,")
        info("KiwiIRC, Glowing Bear, etc.) connect directly in a browser.")
        info("Use a separate port from plain IRC (e.g. 8080 ws://, 8443 wss://).")
        if prompt_yn("Add a WebSocket listener?", default="no"):
            ws_port = prompt_int("WebSocket port", default=8080, min_val=1, max_val=65535)
            ws_tls  = prompt_yn(f"TLS on WebSocket port {ws_port} (wss://)?", default="no")
            ws_hosts = hosts
            if not prompt_yn(
                f"Bind WebSocket port to the same address(es) ({hosts_desc})?",
                default="yes"
            ):
                ws_hosts = _prompt_bind_address("Bind address for WebSocket port")
            for ws_host in ws_hosts:
                conf.upsert_listen(ws_port, host=ws_host, tls=ws_tls, wsock=True)
            ws_desc = ", ".join(h or "all interfaces" for h in ws_hosts)
            ok(f"WebSocket port {ws_port} added ({ws_desc})" +
               (" [wss://]" if ws_tls else " [ws://]"))


def menu_classes_auth(conf, _mode):
    section("Client Classes & Auth")
    conf.upsert_class("users", max_number=4096)
    conf.upsert_class("opers", max_number=10, sendq="1 megabyte", number_per_ip=10)
    conf.upsert_class("server", max_number=10, sendq="2 megabytes", number_per_ip=10)
    conf.upsert_auth()
    ok("Default classes (users/opers/server) and wildcard auth added")


def menu_general(conf, mode):
    section("General Settings")
    conf.upsert_general_key("no_oper_flood", "yes")
    conf.upsert_general_key("disable_auth", "no")

    if mode == "simple":
        conf.upsert_general_key("rdns_lookups", "no")
        ok("Basic general settings applied")
        return

    info("")
    info("rDNS lookups resolve each connecting IP to a hostname before the client")
    info("registers.  This adds ~1-2 s to every connection.  Disable to connect faster.")
    conf.upsert_general_key(
        "rdns_lookups",
        "no" if prompt_yn("Disable rDNS hostname lookups? (faster connections)", "no") else "yes"
    )

    subsection("DNS over TLS (DoT)")
    info("Encrypt all DNS queries using DNS over TLS (RFC 7858).")
    info("Protects against DNS spoofing and passive surveillance.")
    info("Requires ophion built with wolfSSL (standard in most packages).")
    info("")
    if prompt_yn("Enable DNS over TLS (secure_dns)?", default="no"):
        conf.upsert_general_key("secure_dns", "yes")
        info("")
        info("DoT server presets:")
        info("  1) 1.1.1.1         — Cloudflare (fast, privacy-focused, DNSSEC)")
        info("  2) 9.9.9.9         — Quad9 (blocks malicious domains, DNSSEC)")
        info("  3) 8.8.8.8         — Google")
        info("  4) 208.67.222.222  — OpenDNS")
        info("  5) Custom IP address")
        preset = prompt("DoT server", default="1", choices=["1","2","3","4","5"])
        dot_servers = {
            "1": "1.1.1.1",
            "2": "9.9.9.9",
            "3": "8.8.8.8",
            "4": "208.67.222.222",
        }
        if preset in dot_servers:
            dns_server = dot_servers[preset]
        else:
            dns_server = prompt("DoT server IP address", default="1.1.1.1")
        conf.upsert_general_key("dns_server", f'"{dns_server}"')
        dot_port = prompt_int("DoT port (853 is standard)", default=853, min_val=1, max_val=65535)
        conf.upsert_general_key("dns_port", str(dot_port))
        ok(f"DNS over TLS enabled — using {dns_server}:{dot_port}")
    else:
        conf.upsert_general_key("secure_dns", "no")
        ok("DNS over TLS disabled — using plain UDP resolver")

    if mode in ("intermediate", "advanced"):
        subsection("Client Flood Limits")
        conf.upsert_general_key("client_flood_burst_max",
            str(prompt_int("client_flood_burst_max", default=5, min_val=1)))
        conf.upsert_general_key("client_flood_burst_rate",
            str(prompt_int("client_flood_burst_rate", default=40, min_val=1)))

        subsection("KICK / MODE / PROP Flood Controls")
        info("PROP is the IRCX key/value property system (channels, users, accounts).")
        info("prop_flood_count limits how quickly a client may SET properties.")
        info("Set count to 0 to disable.  Opers with mode:god or no_oper_flood are exempt.")
        for op in ("kick", "mode", "prop"):
            count = prompt_int(f"{op}_flood_count (0=off)", default=0, min_val=0)
            conf.upsert_general_key(f"{op}_flood_count", str(count))
            if count > 0:
                conf.upsert_general_key(f"{op}_flood_time",
                    str(prompt_int(f"{op}_flood_time (seconds)", default=10, min_val=1)))

    if mode == "advanced":
        subsection("MODE Parameters")
        conf.upsert_general_key("max_mode_params",
            str(prompt_int("max_mode_params", default=6, min_val=1, max_val=32)))
        conf.upsert_general_key("mode_broadcast_params",
            str(prompt_int("mode_broadcast_params (0=grouped)", default=0, min_val=0)))

        subsection("Server-Link Backpressure")
        info("server_max_sendq: bytes queued before a stuck server link is dropped.")
        info("  Default 10 MiB (10485760).  Set to 0 to disable (not recommended).")
        max_sq = prompt_int("server_max_sendq (bytes, 0=unlimited)",
                            default=10485760, min_val=0)
        conf.upsert_general_key("server_max_sendq", str(max_sq))
        if max_sq > 0:
            warn_pct = prompt_int(
                "server_sendq_warn_percent (log warning at this %% of limit, 0=off)",
                default=75, min_val=0, max_val=100)
            conf.upsert_general_key("server_sendq_warn_percent", str(warn_pct))

        subsection("Oper Channel Privileges")
        info("oper_auto_op — automatically promote IRC operators on channel join.")
        info("  Promotion level is controlled per-oper via privset:")
        info("    mode:auto_admin  → joins with +q (channel owner); full access")
        info("    mode:auto_op     → joins with +o (chanop); access capped")
        info("    (neither set)    → joins with +q when oper_auto_op = yes")
        conf.upsert_general_key(
            "oper_auto_op",
            "yes" if prompt_yn("Enable oper_auto_op?", default="yes") else "no"
        )
        info("")
        info("oper_kick_protection — prevent non-operators from kicking, deopping,")
        info("or silencing IRC operators.  Opers can still kick each other.")
        info("Also lets all O-lined users speak in +m/+n channels regardless of voice.")
        conf.upsert_general_key(
            "oper_kick_protection",
            "yes" if prompt_yn("Enable oper_kick_protection?", default="yes") else "no"
        )

        subsection("CAP_MSEQ — Mode-Sequence Incremental Resync")
        info("CAP_MSEQ assigns a sequence counter to every channel mode change.")
        info("When a server misses a mode change it requests only the missing deltas")
        info("(RESYNC) instead of a full channel reburst.  This saves significant")
        info("bandwidth on netsplit recovery for busy or large channels.")
        info("")
        info("Requires: loadmodule \"m_mseq\" in ircd.conf (see reference.conf).")
        info("Works alongside CAP_HASHCHECK automatically.")
        info("")
        info("The mode-change log depth (MSEQ_LOG_MAX, default 32 entries) is a")
        info("compile-time constant in include/channel.h.  Increase it on networks")
        info("with long splits or high mode-change rates to avoid falling back to")
        info("full rebursts.  Memory cost is negligible (< 2 KB per active channel).")
        if prompt_yn("Load m_mseq module? (adds MSEQ/RESYNC/MRESYNC to conf)", default="yes"):
            conf.ensure_loadmodule("m_mseq")
            ok("m_mseq loadmodule added")
        else:
            info("Skipped.  Add 'loadmodule \"m_mseq\";' to ircd.conf to enable later.")

    # --- Host cloaking (+x umode) ---
    subsection("Host Cloaking (+x umode)")
    info("ip_cloaking_unified provides the +x user mode that hides real hostnames.")
    info("Users set +x to cloak their IP or hostname from other users.")
    info("")
    if prompt_yn("Enable host cloaking (+x umode)?", default="yes"):
        conf.ensure_loadmodule("extensions/ip_cloaking_unified")

        info("")
        info("Available cloaking styles:")
        info("  charybdis  - FNV-based scrambling, e.g. ghijkl.mnopqr.network (default)")
        info("  legacy     - Old custom hash, e.g. DEADBEEF12AB.network")
        info("  entropy    - Weighted entropy hash (charybdis variant)")
        info("  hex        - Hex segments: a7f3.b2c1.d4e5.network")
        info("  unrealircd - UnrealIRCd-style: DEADBEEF.IP.network")
        info("  words      - Adjective-noun: brave-tiger-42.network")
        info("  geo        - Cloud/CDN fake region: us-east-7a3f.cdn.network")
        info("  account    - SASL account name: alice.users.network")
        info("  truncated  - Short hash: 3f7a2b.cloak.network")
        info("  stellar    - Constellation-themed: lyra-vega-42.network")
        info("  base32     - Base32 segments: mfra.oqfb.network")
        info("  forest     - Forest/nature words: cedar-brook-42.network")
        info("  matrix     - Cyberpunk 0x-hex: 0xdeadbeef.0xcafef00d.matrix.network")
        info("  phonetic   - NATO phonetic: alpha-bravo-07.network")
        info("  fullhex    - 64-bit hex block: aabbccdd11223344.network")
        info("  tiered     - Domain-preserving: a3f7bc82.example.com")
        info("  animals    - Color+animal: red-fox-42.network")
        info("  greek      - Greek letters: alpha-omega-07.network")
        info("  elements   - Chemistry: helium-neon-07.network")
        info("  rainbow    - Color pairs: crimson-azure-07.network")
        info("  none       - Disable (+x accepted but does nothing)")
        info("")
        cloak_style = prompt(
            "Choose cloaking style",
            default="charybdis",
            choices=[
                "charybdis", "legacy", "entropy", "hex", "unrealircd",
                "words", "geo", "account", "truncated", "stellar",
                "base32", "forest", "matrix", "phonetic", "fullhex",
                "tiered", "animals", "greek", "elements", "rainbow",
                "none",
            ],
        )
        conf.upsert_general_key("cloaking_style", f'"{cloak_style}"')
        ok(f"Cloaking style set to: {cloak_style}")

        if prompt_yn("Auto-cloak all users on connect (add +x to default_umodes)?",
                     default="yes"):
            # Read existing default_umodes and add +x if not present
            m = re.search(r'default_umodes\s*=\s*"([^"]*)"', conf.text)
            if m:
                existing = m.group(1)
                if 'x' not in existing:
                    new_umodes = existing.rstrip('+') + 'x' if existing else '+x'
                    conf.upsert_general_key("default_umodes", f'"{new_umodes}"')
            else:
                conf.upsert_general_key("default_umodes", '"+ix"')
            ok("default_umodes updated to include +x")
    else:
        info("Skipped.  Add 'loadmodule \"extensions/ip_cloaking_unified\";' to enable later.")

    ok("General settings saved")


# ---------------------------------------------------------------------------
# Channel limits + IRCX PROP/ACCESS + nick–prop integration menu
# ---------------------------------------------------------------------------

def menu_channel_prop(conf, mode):
    section("Channel Limits & IRCX PROP / ACCESS (Nick + Prop)")

    info("IRCX PROP is a key/value property system for channels, users, and accounts.")
    info("Properties set on a registered nick/account persist across sessions.")
    info("max_prop limits how many PROP keys a channel (or user) may store.")
    info("max_access limits the number of IRCX ACCESS list entries per channel.")
    print()

    # --- Channel structural limits ---
    subsection("Channel Structural Limits")
    max_bans = prompt_int(
        "max_bans (max ban entries per channel)", default=100, min_val=10)
    max_chans = prompt_int(
        "max_chans_per_user (channels per user)", default=25, min_val=1)
    use_except = prompt_yn("Enable ban exceptions (+e mode)?", default="yes")
    use_invex  = prompt_yn("Enable invite exceptions (+I mode)?", default="yes")

    # --- PROP limits (channel + nick integration) ---
    subsection("IRCX PROP Limits")
    info("max_prop applies to channel PROP keys AND user property lists.")
    info("Registered nicks/accounts automatically get a PROP namespace.")
    max_prop = prompt_int(
        "max_prop (PROP keys per channel / user)", default=25, min_val=1, max_val=500)
    max_access = prompt_int(
        "max_access (IRCX ACCESS entries per channel)", default=25, min_val=1, max_val=500)

    conf.upsert_channel(
        max_bans=max_bans,
        max_chans_per_user=max_chans,
        max_prop=max_prop,
        max_access=max_access,
        use_except=use_except,
        use_invex=use_invex,
    )

    if mode == "advanced":
        subsection("Advanced Channel Limits")
        max_bans_large = prompt_int(
            "max_bans_large (extended ban list size)", default=500, min_val=100)
        max_listx = prompt_int(
            "max_listx (LISTX result limit)", default=500, min_val=10)
        displayed_usercount = prompt_int(
            "displayed_usercount (show member count above N, 0=always)", default=0, min_val=0)
        conf.upsert_channel(
            max_bans_large=max_bans_large,
            max_listx=max_listx,
            displayed_usercount=displayed_usercount,
        )

        subsection("Channel Modes & Defaults")
        info("use_forward — enable channel forward mode (+f); redirects users to another channel.")
        use_forward = prompt_yn("Enable use_forward (+f mode)?", default="no")
        conf.upsert_channel(use_forward=use_forward)

        info("")
        info("use_knock — enable /KNOCK command; lets users request entry to invite-only channels.")
        use_knock = prompt_yn("Enable use_knock?", default="yes")
        conf.upsert_channel(use_knock=use_knock)
        if use_knock:
            knock_delay = prompt_int(
                "knock_delay (seconds between /KNOCK per user)", default=300, min_val=0)
            knock_delay_channel = prompt_int(
                "knock_delay_channel (seconds between /KNOCK per channel)", default=60, min_val=0)
            conf.upsert_channel(knock_delay=knock_delay, knock_delay_channel=knock_delay_channel)

        info("")
        info("autochanmodes — modes automatically applied to newly created channels.")
        info("  Common: +nt (no-external, topic-lock).  Leave blank for no auto-modes.")
        autochanmodes = prompt("autochanmodes", default="+nt")
        conf.upsert_channel(autochanmodes=autochanmodes)

        info("")
        info("only_ascii_channels — reject channel names containing non-ASCII characters.")
        conf.upsert_channel(
            only_ascii_channels=prompt_yn("Enable only_ascii_channels?", default="no"))

        info("")
        info("disable_local_channels — disable &channel local channels entirely.")
        conf.upsert_channel(
            disable_local_channels=prompt_yn("Disable local channels (&name)?", default="no"))

    # --- Nick + PROP flood integration ---
    subsection("Nick + PROP Flood Controls (general{} integration)")
    info("prop_flood_count limits how quickly clients may SET properties on any entity.")
    info("This applies to channel, user, and account PROP operations together.")
    if prompt_yn("Configure PROP flood limits now?", default="yes"):
        prop_count = prompt_int("prop_flood_count (0=unlimited)", default=6, min_val=0)
        conf.upsert_general_key("prop_flood_count", str(prop_count))
        if prop_count > 0:
            prop_time = prompt_int("prop_flood_time (seconds)", default=10, min_val=1)
            conf.upsert_general_key("prop_flood_time", str(prop_time))
            info(f"PROP rate: max {prop_count} SET operations per {prop_time}s per user.")

    ok("Channel limits and IRCX PROP/nick integration configured")


# ---------------------------------------------------------------------------
# SSL/TLS menu
# ---------------------------------------------------------------------------

def _certbot_existing_domains():
    """Return a list of domain names that already have certbot certificates."""
    live_dir = "/etc/letsencrypt/live"
    if not os.path.isdir(live_dir):
        return []
    domains = []
    try:
        for entry in os.scandir(live_dir):
            if entry.is_dir() and os.path.exists(os.path.join(entry.path, "fullchain.pem")):
                domains.append(entry.name)
    except PermissionError:
        pass
    return sorted(domains)


def menu_tls(conf, mode):
    section("SSL / TLS Configuration")

    block    = conf._get_block("serverinfo") or ""
    _m       = re.search(r'name\s*=\s*"([^"]+)"', block)
    cur_name = _m.group(1) if _m else ""

    # Detect certbot and existing certificates
    certbot_available = bool(shutil.which("certbot"))
    certbot_domains   = _certbot_existing_domains()

    print("  1) Use a self-signed certificate (easy, no domain required)")
    print("  2) Obtain a new Let's Encrypt certificate (requires public domain + port 80)")
    if certbot_domains:
        print(f"  3) Use existing certbot certificate (found: {', '.join(certbot_domains)})")
    else:
        print("  3) Use existing certificate files (enter paths manually)")
    print("  0) Skip TLS setup")
    choice = prompt("Choice", default="0", choices=["0","1","2","3"])

    if choice == "0":
        return

    _tls_default = (DEFAULT_TLS_DIR if "@" not in DEFAULT_TLS_DIR
                    else os.path.join(os.path.dirname(conf.path), "tls"))
    tls_dir = prompt("Directory to store TLS files", default=_tls_default)
    cert = key = None

    if choice == "1":
        name = cur_name or prompt("Server name for the certificate")
        cert, key = setup_selfsigned(tls_dir, name)

    elif choice == "2":
        domain = prompt("Domain name (must have DNS pointing here)",
                        default=cur_name or "")
        email  = prompt("Email address for Let's Encrypt (or press Enter to skip)", default="")
        email  = email if email else None

        webroot = None
        p80 = 80
        if prompt_yn("Use webroot mode (if a web server is running on port 80)?", default="no"):
            webroot = prompt("Webroot path", default="/var/www/html")
        else:
            p80 = prompt_int("Standalone HTTP port", default=80, min_val=1)

        cert, key = setup_letsencrypt(tls_dir, domain, email=email,
                                      webroot=webroot, port=p80 if not webroot else 80)
        if cert and key:
            if prompt_yn("Install weekly auto-renewal cron job?", default="yes"):
                setup_renew_crontab(domain)

    elif choice == "3":
        if certbot_domains:
            # Suggest domain from existing certbot certificates
            default_domain = cur_name if cur_name in certbot_domains else certbot_domains[0]
            domain = prompt(
                "Domain name (certbot certificate to use)",
                default=default_domain,
            )
            le_dir = f"/etc/letsencrypt/live/{domain}"
            suggested_cert = os.path.join(le_dir, "fullchain.pem")
            suggested_key  = os.path.join(le_dir, "privkey.pem")
            if os.path.exists(suggested_cert) and os.path.exists(suggested_key):
                ok(f"Found certbot certificate for {domain!r}")
                cert = prompt("Path to certificate file (PEM)", default=suggested_cert)
                key  = prompt("Path to private key file (PEM)",  default=suggested_key)
            else:
                info(f"No certbot certificate found at {le_dir}; enter paths manually.")
                cert = prompt("Path to certificate file (PEM)")
                key  = prompt("Path to private key file (PEM)")
        else:
            cert = prompt("Path to certificate file (PEM)")
            key  = prompt("Path to private key file (PEM)")

    if choice in ("1","2","3") and cert and key:
        _gen_dh(tls_dir)
        dh_path = os.path.join(tls_dir, "dhparams.pem")

        info("")
        info("Client certificate (certfp) authentication lets users identify to")
        info("services by presenting a TLS client cert instead of a password.")
        info("Requires ssl_client_cert = yes in serverinfo{} so ircd requests")
        info("the client certificate during the TLS handshake.")
        ssl_client_cert = prompt_yn(
            "Enable client certificate (certfp) authentication?", default="no")

        conf.upsert_serverinfo_tls(cert, key, dh_path=dh_path,
                                   ssl_client_cert=ssl_client_cert)
        ok(f"TLS configured: cert={cert}  key={key}")
        if ssl_client_cert:
            ok("Client certificate (certfp) authentication enabled")
        if not os.path.exists(dh_path):
            info("DH params not generated; DHE cipher suites will be unavailable.")
        info("Use sslport = <port>; in your listen{} blocks to enable TLS on a port.")

        if mode in ("intermediate", "advanced"):
            info("")
            info("A dedicated SSL log (fname_ssllog) records per-connection TLS details:")
            info("  cipher suite, certfp fingerprints, and TLS errors.")
            ssl_log = prompt(
                "Path for SSL/TLS log file (blank to skip)",
                default=os.path.join(os.path.dirname(conf.path), "logs", "ssl.log"))
            if ssl_log.strip():
                conf.upsert_log_key("fname_ssllog", ssl_log.strip())
                ok(f"SSL log: {ssl_log.strip()}")


def _find_mkdhparam():
    """Return path to ophion-mkdhparam binary, or None if not found.

    Search order:
      1. $PATH (installed system binary)
      2. meson build tree  (build/tools/, builddir/tools/)
      3. install prefix bin/ next to this script
    """
    script_dir  = os.path.dirname(os.path.abspath(__file__))
    src_root    = os.path.dirname(script_dir)   # parent of tools/
    prefix_dir  = src_root                       # may also be install root

    candidates = [
        shutil.which("ophion-mkdhparam"),
        # meson build output (ninja builds here)
        os.path.join(src_root, "build",    "tools", "ophion-mkdhparam"),
        os.path.join(src_root, "builddir", "tools", "ophion-mkdhparam"),
        # installed alongside setup.py
        os.path.join(prefix_dir, "bin", "ophion-mkdhparam"),
    ]
    return next((p for p in candidates if p and os.path.isfile(p)), None)


def _compile_mkdhparam():
    """Compile tools/mkdhparam.c in a temp dir and return the binary path.

    Uses pkg-config to discover wolfssl flags.  Returns None on failure.
    """
    script_dir = os.path.dirname(os.path.abspath(__file__))
    src        = os.path.join(script_dir, "mkdhparam.c")
    if not os.path.isfile(src):
        return None

    cc_bin = os.environ.get("CC", shutil.which("cc") or shutil.which("gcc") or shutil.which("clang"))
    if not cc_bin:
        return None

    # Discover wolfssl compile/link flags via pkg-config
    cflags, ldflags = [], []
    pkgconfig = shutil.which("pkg-config")
    if pkgconfig:
        for flag_type, args in (("cflags", ["--cflags"]), ("libs", ["--libs"])):
            r = subprocess.run([pkgconfig] + args + ["wolfssl"],
                               capture_output=True, text=True)
            if r.returncode == 0:
                (cflags if flag_type == "cflags" else ldflags).extend(r.stdout.split())

    tmpdir = tempfile.mkdtemp(prefix="ophion-mkdhparam-")
    out    = os.path.join(tmpdir, "ophion-mkdhparam")
    cmd    = [cc_bin] + cflags + [src, "-o", out] + ldflags
    r = subprocess.run(cmd, capture_output=True)
    if r.returncode == 0 and os.path.isfile(out):
        return out

    # Clean up on failure
    shutil.rmtree(tmpdir, ignore_errors=True)
    return None


def _gen_dh(tls_dir, force=False):
    """Write a 2048-bit DH parameter file to tls_dir/dhparams.pem via ophion-mkdhparam.

    DH params are only needed for TLS 1.2 DHE cipher suites; TLS 1.3 uses
    ECDHE exclusively and does not need them.

    If force=True the existing file is removed before regenerating (used by
    --nuke / --nuke-debug so the newly compiled ophion-mkdhparam is always used).
    """
    dh_path = os.path.join(tls_dir, "dhparams.pem")

    if force and os.path.exists(dh_path):
        try:
            os.remove(dh_path)
        except OSError as e:
            warn(f"Could not remove stale dhparams.pem: {e}")

    if os.path.exists(dh_path):
        # Validate the file — a truncated or empty file from a previous failed
        # run must be regenerated, not silently reused.
        try:
            with open(dh_path) as _f:
                _contents = _f.read()
            if ("-----BEGIN DH PARAMETERS-----" in _contents and
                    "-----END DH PARAMETERS-----" in _contents):
                return                           # file looks valid, nothing to do
            warn(f"DH parameters file is malformed: {dh_path} — regenerating")
        except OSError:
            pass                                 # fall through to regenerate
    os.makedirs(tls_dir, exist_ok=True)

    mkdhparam = _find_mkdhparam()
    if not mkdhparam:
        info("ophion-mkdhparam not found — compiling from source…")
        mkdhparam = _compile_mkdhparam()
        if mkdhparam:
            ok("Compiled ophion-mkdhparam successfully.")
        else:
            warn("Could not compile ophion-mkdhparam (wolfssl or cc missing).")

    if mkdhparam:
        info("Generating DH parameters via ophion-mkdhparam…")
        r = subprocess.run([mkdhparam, "-bits", "2048", "-generate", "-out", dh_path],
                           capture_output=True)
        if r.returncode == 0:
            ok(f"DH params: {dh_path}")
            return
        warn(f"ophion-mkdhparam failed: {r.stderr.decode(errors='replace').strip()}")

    warn("Could not generate DH parameters.  DHE cipher suites will be disabled.")
    warn(f"To generate manually:  ophion-mkdhparam -bits 2048 -generate -out {dh_path}")


# ---------------------------------------------------------------------------
# Operators menu
# ---------------------------------------------------------------------------

def _op_auth_tag(conf, name):
    """Return a short auth-method tag string for operator *name*."""
    pat = re.compile(
        rf'operator\s+"{re.escape(name)}"\s*\{{([^}}]*)\}}',
        re.DOTALL | re.IGNORECASE,
    )
    m = pat.search(conf.text)
    if not m:
        return ""
    body = m.group(1)
    has_fp   = bool(re.search(r'fingerprint\s*=', body, re.IGNORECASE))
    fp_only  = bool(re.search(r'\bflags\s*=\s*certfp_only\b', body, re.IGNORECASE))
    has_pass = bool(re.search(r'password\s*=', body, re.IGNORECASE))
    if fp_only:
        return _cyan("certfp-only")
    if has_fp and has_pass:
        return _cyan("password+certfp")
    if has_fp:
        return _cyan("certfp")
    return _dim("password")


def menu_operators(conf):
    while True:
        section("Operators / Admins")
        ops = conf.list_operators()
        if ops:
            print(f"  {len(ops)} operator(s) defined:")
            for o in ops:
                tag = _op_auth_tag(conf, o)
                print(f"    {_bold(o):30s}  {tag}")
        else:
            print(f"  {_dim('No operators defined.')}")
        print()
        print("  1) Add / update operator")
        print("  2) Remove operator")
        print("  3) List operators (detailed)")
        print("  4) Manage privsets")
        print("  0) Back")

        choice = prompt("Choice", default="0", choices=["0","1","2","3","4"])
        if choice == "0":
            break

        elif choice == "1":
            subsection("Add / Update Operator")
            name      = prompt("Operator nick")
            user_mask = prompt("User mask", default="*@*")

            # Authentication method
            print()
            print("  Authentication method:")
            print("  1) Password only")
            print("  2) Password + TLS certificate fingerprint")
            print("  3) TLS certificate fingerprint only (no password)")
            auth_method = prompt("Auth method", default="1", choices=["1","2","3"])

            certfp      = None
            certfp_only = False
            pw          = ""
            is_enc      = True

            if auth_method in ("1", "2"):
                pw, is_enc = get_password("Operator password", allow_plain=True)

            if auth_method in ("2", "3"):
                info("Tip: for Let's Encrypt certs the path is usually")
                info("  /etc/letsencrypt/live/<domain>/fullchain.pem")
                info("The fingerprint must match the server's certfp_method (default: spki_sha512).")
                info("Provide a path to the PEM cert file or paste the fingerprint directly.")
                certfp_input = prompt("Certificate fingerprint (spki_sha512:... or path to PEM cert file)")
                if os.path.exists(certfp_input):
                    certfp = get_cert_fingerprint(certfp_input)
                    if certfp:
                        ok(f"Fingerprint: {certfp}")
                    else:
                        err("Could not extract fingerprint from certificate file "
                            "(ophion-mkfingerprint not found or failed).")
                        info("Paste the fingerprint string directly instead.")
                        certfp = None
                else:
                    certfp = normalize_certfp(certfp_input)
                if auth_method == "3":
                    certfp_only = True

            # Privset
            print()
            print("  Privset presets:")
            for k, desc in PRIVSET_DESCRIPTIONS.items():
                if k in PRIVSET_PRESETS:
                    print(f"    {k:12s}  {desc}")
            existing = conf.list_privsets()
            if existing:
                print(f"  Existing privsets: {', '.join(existing)}")

            ps_choice = prompt("Privset", default="full",
                               choices=list(PRIVSET_PRESETS.keys()) + ["custom"] +
                                       (["existing"] if existing else []))

            if ps_choice == "custom":
                privs = prompt("Enter privs (comma-separated)")
                privset_name = prompt("Privset name", default=f"{name}privs")
                conf.add_privset(privset_name, privs)
            elif ps_choice == "existing":
                privset_name = prompt("Which privset?", choices=existing)
            else:
                privset_name = f"{name}privs"
                conf.add_privset(privset_name, PRIVSET_PRESETS[ps_choice])

            conf.add_operator(name, pw, user_mask, privset_name,
                              is_encrypted=is_enc, certfp=certfp,
                              certfp_only=certfp_only)
            ok(f"Operator '{name}' saved with privset '{privset_name}'")

        elif choice == "2":
            ops = conf.list_operators()
            if not ops:
                info("No operators to remove."); continue
            name = prompt("Operator to remove", choices=ops)
            if prompt_yn(f"Remove '{name}'?", default="no"):
                conf.remove_operator(name)
                ok(f"Removed '{name}'")

        elif choice == "3":
            ops = conf.list_operators()
            if not ops:
                info("None defined.")
            else:
                print()
                for o in ops:
                    pat = re.compile(
                        rf'operator\s+"{re.escape(o)}"\s*\{{([^}}]*)\}}',
                        re.DOTALL | re.IGNORECASE)
                    m = pat.search(conf.text)
                    if not m:
                        continue
                    body = m.group(1)
                    m_user = re.search(r'user\s*=\s*"([^"]+)"', body, re.IGNORECASE)
                    m_ps   = re.search(r'privset\s*=\s*"([^"]+)"', body, re.IGNORECASE)
                    m_fp   = re.search(r'fingerprint\s*=\s*"([^"]+)"', body, re.IGNORECASE)
                    fp_only = bool(re.search(r'\bflags\s*=\s*certfp_only\b', body, re.IGNORECASE))
                    print(f"  {_bold(o)}")
                    if m_user: print(f"    user mask  : {m_user.group(1)}")
                    if m_ps:   print(f"    privset    : {m_ps.group(1)}")
                    auth = _op_auth_tag(conf, o)
                    print(f"    auth       : {auth}")
                    if m_fp:
                        fp = m_fp.group(1)
                        print(f"    fingerprint: {fp[:48]}{'…' if len(fp) > 48 else ''}")
                    if fp_only:
                        info("    certfp-only: SASL EXTERNAL login — no password required")
                    print()

        elif choice == "4":
            menu_privsets(conf)


def menu_privsets(conf):
    while True:
        subsection("Privsets")
        pvs = conf.list_privsets()
        print(f"  Defined: {', '.join(pvs) if pvs else 'none'}")
        print()
        print("  1) Add / update privset")
        print("  2) Remove privset")
        print("  0) Back")
        choice = prompt("Choice", default="0", choices=["0","1","2"])
        if choice == "0": break
        elif choice == "1":
            name = prompt("Privset name")
            print()
            print("  Available privileges (see doc/oper-guide/oprivs.rst for full list):")
            print("  oper:info       oper:kill_global  oper:kill      oper:ban")
            print("  oper:ban_global oper:server       oper:admin     oper:spy")
            print("  oper:notice     oper:cmodes       oper:routing   oper:dehelper")
            print("  auspex")
            print("  mode:god        mode:servnotice   mode:override  mode:helpops")
            print("  mode:auto_op    mode:auto_admin   snomask:nick_changes")
            print("  (use /mode nick +H to hide oper/admin status — not a privset flag)")
            privs = prompt("Privs (comma-separated)")
            conf.add_privset(name, privs)
            ok(f"Privset '{name}' saved")
        elif choice == "2":
            pvs = conf.list_privsets()
            if not pvs:
                info("None defined."); continue
            name = prompt("Privset to remove", choices=pvs)
            if prompt_yn(f"Remove '{name}'?", default="no"):
                conf.remove_privset(name)
                ok(f"Removed '{name}'")


# ---------------------------------------------------------------------------
# Server links menu
# ---------------------------------------------------------------------------

def _server_link_tag(conf, name):
    """Return a short auth/transport summary tag for connect block *name*."""
    pat = re.compile(
        rf'connect\s+"{re.escape(name)}"\s*\{{([^}}]*)\}}',
        re.DOTALL | re.IGNORECASE,
    )
    m = pat.search(conf.text)
    if not m:
        return ""
    body = m.group(1)
    has_fp   = bool(re.search(r'fingerprint\s*=', body, re.IGNORECASE))
    has_pass = bool(re.search(r'send_password\s*=\s*"[^*"]', body, re.IGNORECASE))
    parts = []
    if has_fp and has_pass:
        parts.append(_cyan("certfp+pw"))
    elif has_fp:
        parts.append(_cyan("certfp"))
    else:
        parts.append(_dim("password"))
    m_host = re.search(r'host\s*=\s*"([^"]+)"', body, re.IGNORECASE)
    m_port = re.search(r'port\s*=\s*(\d+)', body, re.IGNORECASE)
    if m_host:
        port_s = f":{m_port.group(1)}" if m_port else ""
        parts.append(m_host.group(1) + port_s)
    return "  ".join(parts)


def menu_servers(conf):
    while True:
        section("Server Links (connect blocks)")
        servers = conf.list_servers()
        if servers:
            print(f"  {len(servers)} link(s) defined:")
            for s in servers:
                tag = _server_link_tag(conf, s)
                print(f"    {_bold(s):30s}  {tag}")
        else:
            print(f"  {_dim('No server links defined.')}")
        print()
        print("  Capabilities are negotiated automatically — both sides must load")
        print("  the same optional modules:")
        print(_dim("    CAP_MSEQ      incremental mode-change resync  (m_mseq)"))
        print(_dim("    CAP_HASHCHECK channel-state hash verification  (built-in)"))
        print(_dim("    CAP_MSGPACK   binary MessagePack framing        (m_startmsgpack)"))
        print(_dim("    CAP_ZSTD      zstd link compression              (m_startcompress)"))
        print()
        print("  1) Add server link")
        print("  2) Remove server link")
        print("  3) View server link details")
        print("  4) Configure transport modules")
        print("  0) Back")

        choice = prompt("Choice", default="0", choices=["0","1","2","3","4"])
        if choice == "0": break

        elif choice == "1":
            subsection("Add Server Link")
            info("Both servers must have matching connect{} blocks pointing at each other.")
            name = prompt("Remote server name (e.g. hub.example.net or ircxleaf01)")
            host = prompt("Remote host / IP")

            # TLS before port so the default port can reflect the choice
            use_ssl = prompt_yn("Use TLS for this link? (recommended)", default="yes")
            port = prompt_int("Port", default=6697 if use_ssl else 6667,
                              min_val=1, max_val=65535)

            # Authentication method
            print()
            print("  Authentication method:")
            if use_ssl:
                print("  1) Certificate fingerprint (certfp) — recommended with TLS")
                print("  2) Certificate fingerprint + password")
                print("  3) Encrypted password (SHA-512 hash)")
                print("  4) Plaintext password (use only on trusted LANs)")
                auth_choice = prompt("Auth method", default="1", choices=["1","2","3","4"])
                # remap to shared labels below: certfp=3, certfp+pw=4, encpw=1, plain=2
                auth_choice = {"1": "3", "2": "4", "3": "1", "4": "2"}[auth_choice]
            else:
                print("  1) Encrypted password (SHA-512 hash — recommended)")
                print("  2) Plaintext password (use only on trusted LANs)")
                print("  3) Certificate fingerprint (certfp) only")
                print("  4) Certificate fingerprint + password")
                auth_choice = prompt("Auth method", default="1", choices=["1","2","3","4"])

            certfp = None
            send_plain = accept_plain = False

            if auth_choice in ("1","2"):
                send_pass, _ = get_password("Password WE send to them",
                                            allow_plain=(auth_choice=="2"))
                accept_raw, accept_enc = get_password("Password THEY send to us",
                                                       allow_plain=(auth_choice=="2"))
                accept_pass = accept_raw
                accept_plain = not accept_enc
                send_plain   = (auth_choice == "2")

            elif auth_choice == "3":
                info("Tip: for Let's Encrypt certs the path is usually")
                info("  /etc/letsencrypt/live/<domain>/fullchain.pem")
                certfp_input = prompt("Their certificate fingerprint (spki_sha512:... or path to PEM cert)")
                if os.path.exists(certfp_input):
                    certfp = get_cert_fingerprint(certfp_input)
                    if not certfp:
                        err("Could not extract fingerprint from certificate file "
                            "(ophion-mkfingerprint not found or failed).")
                        info("Paste the fingerprint string directly instead.")
                else:
                    certfp = normalize_certfp(certfp_input)
                send_pass = accept_pass = "*"   # dummy; certfp takes precedence

            elif auth_choice == "4":
                send_pass, _  = get_password("Password WE send", allow_plain=False)
                accept_pass, accept_enc = get_password("Password THEY send", allow_plain=False)
                accept_plain = not accept_enc
                info("Tip: for Let's Encrypt certs the path is usually")
                info("  /etc/letsencrypt/live/<domain>/fullchain.pem")
                certfp_input = prompt("Their certificate fingerprint (spki_sha512:... or path to PEM cert)")
                if os.path.exists(certfp_input):
                    certfp = get_cert_fingerprint(certfp_input)
                    if not certfp:
                        err("Could not extract fingerprint from certificate file "
                            "(ophion-mkfingerprint not found or failed).")
                        info("Paste the fingerprint string directly instead.")
                else:
                    certfp = normalize_certfp(certfp_input)

            hub_mask = prompt("Hub mask", default="*")
            base_flags = []
            if not accept_plain:
                base_flags.append("encrypted")
            base_flags.append("topicburst")
            if use_ssl:
                base_flags.append("ssl")
            flags = prompt("Flags", default=", ".join(base_flags))

            conf.upsert_class("server", max_number=10, sendq="2 megabytes", number_per_ip=10)
            conf.add_server(
                name=name, host=host,
                send_password=send_pass,
                accept_password=accept_pass,
                port=port, hub_mask=hub_mask, flags=flags,
                certfp=certfp,
                send_is_plain=send_plain,
                accept_is_plain=accept_plain,
            )
            ok(f"Server link '{name}' added" + (" [TLS]" if use_ssl else ""))
            if certfp:
                info(f"certfp: {certfp[:32]}...")
                info("Make sure you have the correct certificate installed.")
            if use_ssl and not certfp:
                warn("TLS link without certfp — consider adding a fingerprint for")
                warn("mutual certificate verification (auth method 1 or 2).")

        elif choice == "2":
            servers = conf.list_servers()
            if not servers:
                info("None to remove."); continue
            name = prompt("Server to remove", choices=servers)
            if prompt_yn(f"Remove '{name}'?", default="no"):
                conf.remove_server(name)
                ok(f"Removed '{name}'")

        elif choice == "3":
            servers = conf.list_servers()
            if not servers:
                info("None defined.")
            else:
                for s in servers:
                    pat = re.compile(
                        rf'connect\s+"{re.escape(s)}"\s*\{{([^}}]*)\}}',
                        re.DOTALL | re.IGNORECASE)
                    m = pat.search(conf.text)
                    body = m.group(1) if m else ""
                    print()
                    print(f"  {_bold(s)}")
                    for key in ("host", "port", "hub_mask", "class", "flags"):
                        km = re.search(
                            rf'{key}\s*=\s*"?([^";]+)"?', body, re.IGNORECASE)
                        if km:
                            print(f"    {key:15s}: {km.group(1).strip()}")
                    has_fp = re.search(r'fingerprint\s*=\s*"([^"]+)"', body, re.IGNORECASE)
                    if has_fp:
                        fp = has_fp.group(1)
                        print(f"    {'fingerprint':15s}: {fp[:52]}{'…' if len(fp)>52 else ''}")
                    auth = _server_link_tag(conf, s)
                    print(f"    {'auth method':15s}: {auth}")

        elif choice == "4":
            subsection("Server-Link Transport Modules")
            info("These modules add optional transport upgrades to S2S links.")
            info("Both ends of the link must load the same modules for a capability")
            info("to be negotiated — it is safe to load them even if the remote")
            info("server does not; the handshake simply won't activate that feature.")
            print()
            info("m_startmsgpack (CAP_MSGPACK): replaces \\r\\n-delimited IRC text with")
            info("  compact 4-byte-length-prefixed binary MessagePack frames.")
            info("  Reduces per-message overhead; no external library required.")
            if prompt_yn("Load m_startmsgpack (MessagePack framing)?", default="yes"):
                conf.ensure_loadmodule("m_startmsgpack")
                ok("m_startmsgpack enabled")
            print()
            info("m_startcompress (CAP_ZSTD): wraps the S2S byte stream in zstd")
            info("  frames for bandwidth savings during server bursts.")
            info("  Requires libzstd at build time and 'compressed;' in connect{}.")
            info("  Mutually exclusive with MessagePack on the same link.")
            if prompt_yn("Load m_startcompress (zstd S2S compression)?", default="no"):
                conf.ensure_loadmodule("m_startcompress")
                ok("m_startcompress enabled")
                info("Remember to add 'compressed;' to each connect{} block that")
                info("should use compression.")
            print()
            info("m_mseq (CAP_MSEQ): incremental mode-change resync — servers")
            info("  request only missing mode deltas after a netsplit instead of")
            info("  a full channel reburst.  Saves bandwidth on recovery.")
            if prompt_yn("Load m_mseq (mode-sequence resync)?", default="yes"):
                conf.ensure_loadmodule("m_mseq")
                ok("m_mseq enabled")


# ---------------------------------------------------------------------------
# Services menu
# ---------------------------------------------------------------------------

def menu_services(conf, mode):
    section("Services Configuration")
    info("Services provide nick/channel registration, memos, vhosts, and more.")

    enable = prompt_yn("Enable services?", default="yes")
    if not enable:
        conf.upsert_services(enabled=False)
        ok("Services disabled")
        return

    db_path = prompt("Services database path",
                     default=os.path.join(os.path.dirname(conf.path), "services.db"))
    reg_open = prompt_yn("Allow new user registrations?", default="yes")

    hub = False
    nick_expire = 30
    chan_expire = 60
    enforce_delay = 30
    maxnicks = 10
    maxmemos = 20

    if mode != "simple":
        hub = prompt_yn("Is this server a hub (routes between other servers)?",
                        default="no")
        nick_expire = prompt_int("Nick expiry in days (0 = never expire)",
                                 default=30, min_val=0)
        chan_expire  = prompt_int("Channel expiry in days (0 = never expire)",
                                  default=60, min_val=0)

    if mode == "advanced":
        enforce_delay = prompt_int(
            "Enforce delay: seconds after connect before nick enforcement",
            default=30, min_val=0)
        maxnicks  = prompt_int("Max nicks per account", default=10, min_val=1)
        maxmemos  = prompt_int("Max memos per account", default=20, min_val=1)

    conf.upsert_services(
        enabled=True,
        hub=hub,
        db_path=db_path,
        nick_expire_days=nick_expire,
        chan_expire_days=chan_expire,
        enforce_delay_secs=enforce_delay,
        maxnicks=maxnicks,
        maxmemos=maxmemos,
        registration_open=reg_open,
    )
    ok("Services configured")
    if reg_open:
        info("Users can register with: REGISTER <email> <password>")
    else:
        info("Registration is closed — accounts must be created by an oper.")
    print()
    info("Nick + PROP integration: each registered nick/account automatically")
    info("  gets a persistent IRCX PROP namespace (m_ircx_prop_entity_account).")
    info("  Properties on accounts survive disconnect and are restored on identify.")
    info("  Channel PROP keys (max_prop in channel{}) and user PROP flood limits")
    info("  (prop_flood_count in general{}) govern the full PROP system.")
    info("  Configure those limits via option 9 (Channel limits & PROP) in the main menu.")


# ---------------------------------------------------------------------------
# IRCX Modules menu
# ---------------------------------------------------------------------------

def menu_ircx_modules(conf):
    """Configure which IRCX modules are loaded in ircd.conf."""
    section("IRCX Modules")
    info("IRCX extends IRC with channel modes, user modes, properties, and commands")
    info("from the IRCX draft specification (draft-pfenning-irc-extensions-04).")
    info("All IRCX features are optional loadable modules — enable only what you need.")
    print()

    # ── Quick option ────────────────────────────────────────────────────────
    subsection("Quick Load")
    info("You can load ALL recommended IRCX modules in one step, or configure")
    info("each one individually.")
    load_all = prompt_yn("Load ALL recommended IRCX modules now (skip per-module prompts)?",
                         default="no")
    if load_all:
        for mod in [
            "m_ircx_base",
            "m_ircx_modes",
            "m_ircx_auditorium",
            "m_ircx_whisper",
            "m_ircx_auth",
            "m_ircx_create",
            "m_ircx_listx",
            "m_ircx_modex",
            "m_ircx_oper",
            "m_ircx_oper_godmode",
            "m_ircx_prop",
            "m_ircx_prop_channel_builtins",
            "m_ircx_prop_user_profile",
            "m_ircx_prop_entity_account",
            "m_ircx_prop_entity_channel",
            "m_ircx_prop_entity_user",
            "m_ircx_prop_ownerkey",
            "m_ircx_prop_opkey",
            "m_ircx_prop_onjoin",
            "m_ircx_prop_onpart",
            "m_ircx_prop_member_of",
            "m_ircx_access",
            "m_ircx_event",
        ]:
            conf.ensure_loadmodule(mod)
            ok(f"  {mod}")
        if prompt_yn("Also load m_ircx_comic (Microsoft Comic Chat support)?",
                     default="no"):
            conf.ensure_loadmodule("m_ircx_comic")
            ok("  m_ircx_comic")
        conf.upsert_general_key("oper_auto_op", "yes")
        conf.upsert_general_key("oper_kick_protection", "yes")
        ok("All recommended IRCX modules loaded")
        ok("oper_auto_op = yes, oper_kick_protection = yes")
        return

    # ── Core ────────────────────────────────────────────────────────────────
    subsection("Core IRCX Protocol")
    info("m_ircx_base provides the base IRCX protocol negotiation (RPL_IRCX 800,")
    info("ISIRCX probe, IRCX server capability advertisement).  Required by all")
    info("other IRCX modules.")
    if prompt_yn("Load m_ircx_base (required for any IRCX feature)?", default="yes"):
        conf.ensure_loadmodule("m_ircx_base")
        ok("m_ircx_base enabled")

    # ── Channel modes ────────────────────────────────────────────────────────
    subsection("IRCX Channel Modes (m_ircx_modes)")
    info("Provides: +u KNOCK, +h HIDDEN, +a AUTHONLY, +d CLONEABLE, +E CLONE,")
    info("          +f NOFORMAT, +z SERVICE")
    info("Also adds the IRCX visibility model (PUBLIC/PRIVATE/HIDDEN/SECRET).")
    if prompt_yn("Load m_ircx_modes (core IRCX channel modes)?", default="yes"):
        conf.ensure_loadmodule("m_ircx_modes")
        ok("m_ircx_modes enabled")

    subsection("Auditorium Mode (m_ircx_auditorium)")
    info("Provides: +x AUDITORIUM — only channel operators visible to non-ops;")
    info("JOIN/PART/QUIT from non-ops suppressed for non-ops.  Ideal for large")
    info("announcement channels, lectures, or events.")
    if prompt_yn("Load m_ircx_auditorium (+x mode)?", default="yes"):
        conf.ensure_loadmodule("m_ircx_auditorium")
        ok("m_ircx_auditorium enabled")

    subsection("WHISPER Command (m_ircx_whisper)")
    info("Provides: WHISPER command (private message to a channel member via the")
    info("channel context) and +w NOWHISPER channel mode.")
    if prompt_yn("Load m_ircx_whisper (WHISPER command + +w mode)?", default="yes"):
        conf.ensure_loadmodule("m_ircx_whisper")
        ok("m_ircx_whisper enabled")

    # ── Commands ─────────────────────────────────────────────────────────────
    subsection("IRCX Commands")

    if prompt_yn("Load m_ircx_auth (AUTH command — SASL alternative)?", default="yes"):
        conf.ensure_loadmodule("m_ircx_auth")
        ok("m_ircx_auth enabled")

    if prompt_yn("Load m_ircx_create (CREATE command — atomic channel creation)?",
                 default="yes"):
        conf.ensure_loadmodule("m_ircx_create")
        ok("m_ircx_create enabled")

    if prompt_yn("Load m_ircx_listx (LISTX command — extended channel listing with filters)?",
                 default="yes"):
        conf.ensure_loadmodule("m_ircx_listx")
        ok("m_ircx_listx enabled")

    if prompt_yn("Load m_ircx_modex (MODEX command — query/set modes by IRCX name)?",
                 default="yes"):
        conf.ensure_loadmodule("m_ircx_modex")
        ok("m_ircx_modex enabled")

    # ── Oper tools ────────────────────────────────────────────────────────────
    subsection("Oper Tools")
    info("m_ircx_oper provides:")
    info("  +z GAG user mode — globally silences a user (oper-only set/unset)")
    info("  GAG command — toggle/set/unset GAG on a user")
    info("  OPFORCE command — force join/op/kick/mode as an oper (requires oper:admin)")
    if prompt_yn("Load m_ircx_oper (GAG + OPFORCE)?", default="yes"):
        conf.ensure_loadmodule("m_ircx_oper")
        ok("m_ircx_oper enabled")

    subsection("Oper God Mode & Auto-Promote (m_ircx_oper_godmode)")
    info("Provides:")
    info("  +G god mode umode — bypasses all channel restrictions (requires mode:god)")
    info("  oper_auto_op — auto-promote opers to chanop/owner on channel join")
    info("  oper_kick_protection — prevent non-opers from kicking/deopping opers")
    if prompt_yn("Load m_ircx_oper_godmode (god mode + auto-op)?", default="yes"):
        conf.ensure_loadmodule("m_ircx_oper_godmode")
        ok("m_ircx_oper_godmode enabled")
        if prompt_yn("Enable oper_auto_op (auto-promote opers on channel join)?",
                     default="yes"):
            conf.upsert_general_key("oper_auto_op", "yes")
            ok("oper_auto_op = yes")
        else:
            conf.upsert_general_key("oper_auto_op", "no")
        if prompt_yn("Enable oper_kick_protection (block non-opers from kicking opers)?",
                     default="yes"):
            conf.upsert_general_key("oper_kick_protection", "yes")
            ok("oper_kick_protection = yes")
        else:
            conf.upsert_general_key("oper_kick_protection", "no")

    # ── PROP system ────────────────────────────────────────────────────────────
    subsection("PROP System (key/value properties)")
    info("PROP provides a key/value property system for channels, users, and accounts.")
    info("m_ircx_prop is the core — required for all PROP sub-modules.")
    if prompt_yn("Load m_ircx_prop (PROP command core)?", default="yes"):
        conf.ensure_loadmodule("m_ircx_prop")
        ok("m_ircx_prop enabled")

        if prompt_yn("  Load m_ircx_prop_channel_builtins (OID/NAME/CREATION/TOPIC/MEMBERCOUNT/"
                     "MEMBERKEY/MEMBERLIMIT/PICS/LAG/CLIENT properties)?", default="yes"):
            conf.ensure_loadmodule("m_ircx_prop_channel_builtins")
            ok("  m_ircx_prop_channel_builtins enabled")

        if prompt_yn("  Load m_ircx_prop_user_profile (URL/GENDER/PICTURE/LOCATION/BIO/"
                     "REALNAME/EMAIL user properties)?", default="yes"):
            conf.ensure_loadmodule("m_ircx_prop_user_profile")
            ok("  m_ircx_prop_user_profile enabled")

        if prompt_yn("  Load m_ircx_prop_entity_account (account entity properties — "
                     "persistent across sessions)?", default="yes"):
            conf.ensure_loadmodule("m_ircx_prop_entity_account")
            ok("  m_ircx_prop_entity_account enabled")

        if prompt_yn("  Load m_ircx_prop_entity_channel (channel entity properties)?",
                     default="yes"):
            conf.ensure_loadmodule("m_ircx_prop_entity_channel")
            ok("  m_ircx_prop_entity_channel enabled")

        if prompt_yn("  Load m_ircx_prop_entity_user (user entity properties)?",
                     default="yes"):
            conf.ensure_loadmodule("m_ircx_prop_entity_user")
            ok("  m_ircx_prop_entity_user enabled")

        if prompt_yn("  Load m_ircx_prop_ownerkey (OWNERKEY — grants +q on join with key)?",
                     default="yes"):
            conf.ensure_loadmodule("m_ircx_prop_ownerkey")
            ok("  m_ircx_prop_ownerkey enabled")

        if prompt_yn("  Load m_ircx_prop_opkey (OPKEY/HOSTKEY — grants +o on join with key)?",
                     default="yes"):
            conf.ensure_loadmodule("m_ircx_prop_opkey")
            ok("  m_ircx_prop_opkey enabled")

        if prompt_yn("  Load m_ircx_prop_onjoin (ONJOIN channel property)?", default="yes"):
            conf.ensure_loadmodule("m_ircx_prop_onjoin")
            ok("  m_ircx_prop_onjoin enabled")

        if prompt_yn("  Load m_ircx_prop_onpart (ONPART channel property)?", default="yes"):
            conf.ensure_loadmodule("m_ircx_prop_onpart")
            ok("  m_ircx_prop_onpart enabled")

        if prompt_yn("  Load m_ircx_prop_member_of (MEMBER_OF channel property)?",
                     default="yes"):
            conf.ensure_loadmodule("m_ircx_prop_member_of")
            ok("  m_ircx_prop_member_of enabled")

    # ── ACCESS system ─────────────────────────────────────────────────────────
    subsection("Channel Access Lists (m_ircx_access)")
    info("Provides the ACCESS command: persistent OWNER/HOST/VOICE/DENY/GRANT/QUIET")
    info("entries per channel.  For registered channels, entries are synced to the")
    info("services database and survive server restarts.")
    if prompt_yn("Load m_ircx_access (ACCESS command + channel access lists)?",
                 default="yes"):
        conf.ensure_loadmodule("m_ircx_access")
        ok("m_ircx_access enabled")

    # ── EVENT monitoring ──────────────────────────────────────────────────────
    subsection("Oper Event Monitoring (m_ircx_event)")
    info("Provides the EVENT command: opers subscribe to real-time notifications")
    info("for CHANNEL, MEMBER, USER, SERVER, OPERSPY, and OPERWALL events.")
    if prompt_yn("Load m_ircx_event (EVENT command)?", default="yes"):
        conf.ensure_loadmodule("m_ircx_event")
        ok("m_ircx_event enabled")

    # ── Microsoft Comic Chat ───────────────────────────────────────────────────
    subsection("Microsoft Comic Chat Support (m_ircx_comic)")
    info("Provides MCC, MCCGUID, MCCEX PROP keys for Microsoft Chat/Comic Chat")
    info("character metadata.  Advertised via ISUPPORT COMICCHAT.")
    info("Only needed if you want to support legacy Microsoft Chat clients.")
    if prompt_yn("Load m_ircx_comic (Microsoft Comic Chat support)?", default="no"):
        conf.ensure_loadmodule("m_ircx_comic")
        ok("m_ircx_comic enabled")

    ok("IRCX module configuration complete")
    print()
    info("Flood limits for PROP and MODE operations are configured under")
    info("option 3 (Flood & general limits) or option 8 (Channel limits & IRCX PROP).")


# ---------------------------------------------------------------------------
# GeoIP menu
# ---------------------------------------------------------------------------

# Well-known system paths where MaxMind .mmdb files are commonly installed
_GEOIP_DEFAULT_PATHS = [
    "/usr/share/GeoIP",
    "/var/lib/GeoIP",
    "/usr/local/share/GeoIP",
    "/usr/share/GeoIP2",          # Some Arch/Debian variants
    "/var/lib/GeoIP2",
    "/etc/GeoIP",                 # Alpine / custom installs
]

_GEOIP_DB_NAMES = {
    'country_db': ("GeoLite2-Country.mmdb", "GeoIP2-Country.mmdb"),
    'asn_db':     ("GeoLite2-ASN.mmdb",),
    'city_db':    ("GeoLite2-City.mmdb",    "GeoIP2-City.mmdb"),
}


def _geoip_find_default(field):
    """Return the first existing default path for a GeoIP database field, or ''."""
    for directory in _GEOIP_DEFAULT_PATHS:
        for name in _GEOIP_DB_NAMES.get(field, ()):
            candidate = os.path.join(directory, name)
            if os.path.exists(candidate):
                return candidate
    return ''


# ---------------------------------------------------------------------------
# GeoIP download sources
#
# Each entry has:
#   name        — display name shown to user
#   license     — brief license note
#   urls        — dict mapping field → (url_or_callable, dest_filename, is_gzip)
#
# Sources are tried in order by _geoip_download_databases().
# ---------------------------------------------------------------------------
def _dbip_url(kind):
    """Return the current-month DB-IP Lite download URL for 'country', 'asn', or 'city'."""
    ym = datetime.datetime.now().strftime("%Y-%m")
    return f"https://download.db-ip.com/free/dbip-{kind}-lite-{ym}.mmdb.gz"


_GEOIP_SOURCES = [
    {
        'name':    'P3TERX GeoLite2 mirror (GitHub)',
        'license': 'GeoLite2 — free, no account required via this mirror',
        'urls': {
            'country_db': ('https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-Country.mmdb',
                           'GeoLite2-Country.mmdb', False),
            'asn_db':     ('https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-ASN.mmdb',
                           'GeoLite2-ASN.mmdb', False),
            'city_db':    ('https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-City.mmdb',
                           'GeoLite2-City.mmdb', False),
        },
    },
    {
        'name':    'DB-IP Lite (db-ip.com)',
        'license': 'Creative Commons Attribution 4.0 — attribution required',
        'urls': {
            'country_db': (lambda: _dbip_url('country'), 'GeoLite2-Country.mmdb', True),
            'asn_db':     (lambda: _dbip_url('asn'),     'GeoLite2-ASN.mmdb',     True),
            'city_db':    (lambda: _dbip_url('city'),    'GeoLite2-City.mmdb',    True),
        },
    },
    {
        'name':    'wp-statistics GeoLite2 mirror (GitHub)',
        'license': 'GeoLite2 — free, no account required via this mirror',
        'urls': {
            'country_db': ('https://github.com/wp-statistics/GeoLite2/releases/latest/download/GeoLite2-Country.mmdb',
                           'GeoLite2-Country.mmdb', False),
            'asn_db':     ('https://github.com/wp-statistics/GeoLite2/releases/latest/download/GeoLite2-ASN.mmdb',
                           'GeoLite2-ASN.mmdb', False),
            'city_db':    ('https://github.com/wp-statistics/GeoLite2/releases/latest/download/GeoLite2-City.mmdb',
                           'GeoLite2-City.mmdb', False),
        },
    },
    {
        'name':    'alecthw mmdb_china_ip_list mirror (GitHub)',
        'license': 'GeoLite2 — free, no account required via this mirror',
        'urls': {
            'country_db': ('https://github.com/alecthw/mmdb_china_ip_list/releases/latest/download/Country.mmdb',
                           'GeoLite2-Country.mmdb', False),
            'asn_db':     ('https://github.com/alecthw/mmdb_china_ip_list/releases/latest/download/ASN.mmdb',
                           'GeoLite2-ASN.mmdb', False),
        },
    },
    {
        'name':    'ipinfo.io free MMDB',
        'license': 'ipinfo.io — free tier, no account for basic files',
        'urls': {
            'country_db': ('https://ipinfo.io/data/free/country.mmdb',
                           'GeoLite2-Country.mmdb', False),
            'asn_db':     ('https://ipinfo.io/data/free/asn.mmdb',
                           'GeoLite2-ASN.mmdb', False),
        },
    },
]


def _geoip_fetch(url, dest_path, gz):
    """Download url to dest_path, decompressing gzip if gz=True.
    Prints progress dots.  Returns (True, '') or (False, error_str)."""
    if callable(url):
        url = url()
    try:
        req = urllib.request.Request(
            url,
            headers={'User-Agent': 'ophion-setup/1.0 (GeoIP database downloader)'}
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = b''
            total = int(resp.headers.get('Content-Length', 0))
            chunk_size = 65536
            downloaded = 0
            sys.stdout.write('    downloading ')
            sys.stdout.flush()
            while True:
                chunk = resp.read(chunk_size)
                if not chunk:
                    break
                raw += chunk
                downloaded += len(chunk)
                sys.stdout.write('.')
                sys.stdout.flush()
            print()
        if gz:
            raw = _gzip.decompress(raw)
        os.makedirs(os.path.dirname(dest_path) or '.', exist_ok=True)
        with open(dest_path, 'wb') as f:
            f.write(raw)
        return True, ''
    except Exception as exc:
        print()
        return False, str(exc)


def _geoip_download_databases(dest_dir, fields=('country_db', 'asn_db', 'city_db')):
    """Interactive downloader: let user pick source(s) and download selected DBs.
    Returns dict of {field: dest_path} for successfully downloaded files."""
    os.makedirs(dest_dir, exist_ok=True)

    section("Download GeoIP Databases")
    info(f"Destination directory: {dest_dir}")
    print()
    info("Available sources:")
    for i, src in enumerate(_GEOIP_SOURCES, 1):
        avail = ', '.join(f.replace('_db', '').upper() for f in fields if f in src['urls'])
        info(f"  {i}. {src['name']}")
        info(f"     {src['license']}")
        info(f"     Provides: {avail}")
        print()

    choice = prompt(
        "Select source (or 'a' to try all in order until success)",
        choices=[str(i) for i in range(1, len(_GEOIP_SOURCES) + 1)] + ['a', '0'],
        default='a',
        hint=f"1-{len(_GEOIP_SOURCES)}=specific source  a=auto (try all)  0=cancel",
    )

    if choice == '0':
        return {}

    if choice == 'a':
        sources_to_try = _GEOIP_SOURCES
    else:
        sources_to_try = [_GEOIP_SOURCES[int(choice) - 1]]

    field_labels = {'country_db': 'Country', 'asn_db': 'ASN', 'city_db': 'City'}
    results = {}

    for field in fields:
        label = field_labels.get(field, field)
        info(f"Fetching {label} database…")
        success = False
        for src in sources_to_try:
            if field not in src['urls']:
                continue
            url, dest_name, gz = src['urls'][field]
            dest_path = os.path.join(dest_dir, dest_name)
            info(f"  Trying {src['name']}…")
            ok_dl, err = _geoip_fetch(url, dest_path, gz)
            if ok_dl:
                ok(f"  {label} → {dest_path}")
                results[field] = dest_path
                success = True
                break
            else:
                warn(f"  Failed: {err}")
        if not success:
            warn(f"  All sources failed for {label} database.")
        print()

    return results


def menu_geoip(conf):
    section("GeoIP Configuration")
    info("GeoIP enriches connecting users with country, state, city, and")
    info("ASN (network operator) data using MaxMind GeoLite2 or GeoIP2")
    info("databases.  It is a built-in core feature — no extra module needed.")
    info("")
    info("GeoIP data appears in:")
    info("  • WHOIS (numeric 344): country, region, city, ASN — opers/auspex/self")
    info("  • PROP <nick>: read-only keys COUNTRY, REGION, CITY, ASN, ASORG")
    info("  • SNO_CCONN connection notices (+c snomask)")
    info("  • Extbans: $G:US (country code), $N:15169 (ASN number)")
    info("")
    info("Database files (free registration required at maxmind.com):")
    info("  GeoLite2-Country.mmdb — country code")
    info("  GeoLite2-ASN.mmdb     — AS number + organisation")
    info("  GeoLite2-City.mmdb    — city + state/region (optional)")
    info("")
    info("Install packages:")
    info("  Debian/Ubuntu:   apt install geoipupdate")
    info("  Red Hat/Fedora:  dnf install geoipupdate")
    info("  Alpine:          apk add geoipupdate")
    info("  Or download from: https://www.maxmind.com/en/geolite2/signup")
    info("")
    info("Without any geoip{} block the server auto-probes:")
    for d in _GEOIP_DEFAULT_PATHS:
        info(f"  {d}/GeoLite2-*.mmdb")
    print()

    existing = conf.get_geoip()
    auto_found = {}
    for field in ('country_db', 'asn_db', 'city_db'):
        auto_found[field] = _geoip_find_default(field)

    # Show current / auto-detected status
    if existing:
        info("Current geoip{} block in ircd.conf:")
        for field, label in (
            ('country_db', 'Country DB'),
            ('asn_db',     'ASN DB    '),
            ('city_db',    'City DB   '),
        ):
            val = existing.get(field, '')
            if val:
                exists_mark = " ✓" if os.path.exists(val) else " ✗ (FILE NOT FOUND)"
                info(f"  {label}: {val}{exists_mark}")
            else:
                auto = auto_found.get(field, '')
                if auto:
                    info(f"  {label}: (auto-detected: {auto})")
                else:
                    info(f"  {label}: (not configured — database not found in default paths)")
    else:
        info("No geoip{} block in ircd.conf — using auto-detection.")
        any_found = any(v for v in auto_found.values())
        if any_found:
            info("Auto-detected databases:")
            for field, label in (
                ('country_db', 'Country DB'),
                ('asn_db',     'ASN DB    '),
                ('city_db',    'City DB   '),
            ):
                auto = auto_found.get(field, '')
                if auto:
                    info(f"  {label}: {auto}")
                else:
                    info(f"  {label}: not found")
        else:
            warn("No GeoIP databases found in default paths.")
            warn("GeoIP lookups will be skipped until databases are installed.")
    print()

    choice = prompt(
        "Configure GeoIP databases",
        choices=["1", "2", "3", "0"],
        default="3",
        hint="1=enter paths manually  2=auto-detect (remove explicit paths)  3=download now  0=cancel",
    )

    if choice == "0":
        return

    if choice == "2":
        # Remove geoip block entirely
        block = conf._get_block("geoip")
        if block:
            conf.text = conf.text.replace(block, '', 1)
            conf.text = re.sub(r'\ngeoip\s*;\n', '\n', conf.text)
        ok("geoip{} block removed — server will auto-detect databases.")
        return

    if choice == "3":
        # Download databases alongside ircd.conf in the etc/ directory
        etc_dir = os.path.dirname(os.path.abspath(conf.path))
        dest_dir = etc_dir
        info(f"Databases will be downloaded to: {dest_dir}")

        want = {}
        for field, label in (('country_db', 'Country'), ('asn_db', 'ASN'), ('city_db', 'City')):
            want[field] = prompt_yn(f"Download {label} database?",
                                    default="yes" if field != 'city_db' else "no")
        fields_to_dl = [f for f, v in want.items() if v]
        if not fields_to_dl:
            warn("Nothing selected.")
            return

        downloaded = _geoip_download_databases(dest_dir, fields=fields_to_dl)

        if not downloaded:
            warn("No databases were downloaded.")
            return

        conf.upsert_geoip(**downloaded)
        ok("geoip{} block updated in ircd.conf.")
        info("Run REHASH or restart the server to load the new databases.")
        return

    # choice == "1": enter paths manually
    print()
    info("Enter the full path to each database file, or leave blank to")
    info("use auto-detection for that database.")
    print()

    paths = {}
    for field, label, desc in (
        ('country_db', 'Country DB', 'Required for $G extban and WHOIS country display.'),
        ('asn_db',     'ASN DB',     'Required for $N extban and WHOIS AS number display.'),
        ('city_db',    'City DB',    'Optional; adds city/state to WHOIS and snotices.'),
    ):
        info(f"  {desc}")
        auto = auto_found.get(field, '')
        existing_val = (existing or {}).get(field, '')
        default = existing_val or auto or ''
        hint = f" [auto: {auto}]" if (auto and not existing_val) else ""
        val = prompt(f"{label} path{hint}", default=default)
        if val and not os.path.exists(val):
            warn(f"File not found: {val}")
            warn("Path will be saved; make sure the file exists before starting the server.")
        paths[field] = val
        print()

    conf.upsert_geoip(**paths)
    ok("geoip{} block updated in ircd.conf.")
    info("Run REHASH or restart the server to load the new databases.")


# ---------------------------------------------------------------------------
# News bot menu
# ---------------------------------------------------------------------------

def menu_newsd(conf):
    section("News Bot")
    info("The Ophion news bot (m_news.py) runs inside the ircd as a pseudo-client.")
    info("No daemon, no external process, no IRC connection needed.")
    info("  • Introduces NewsBot with umode +S (service protection)")
    info("  • Auto-voiced +v on join; immune to kick and flood limits")
    info("  • 19 built-in RSS sources across world, tech, politics, sports, and more")
    info("  • Commands: !news, !sources, !newshelp, !newsjoin, !newspart")
    print()
    _menu_news_module(conf)


def _mnews_prefix(conf_path=None):
    """Return the installation prefix, trying conf_path first, then _detect_install_root().

    conf_path is e.g. /home/kain/ircd/etc/ircd.conf  →  prefix = /home/kain/ircd
    """
    if conf_path:
        # <prefix>/etc/ircd.conf  →  two levels up gives prefix
        prefix = os.path.dirname(os.path.dirname(os.path.abspath(conf_path)))
        if os.path.isdir(os.path.join(prefix, "etc")):
            return prefix
    return _detect_install_root()


def _mnews_conf_path(conf_path=None):
    """Return the path to <prefix>/etc/news.conf (JSON config for the news bot)."""
    prefix = _mnews_prefix(conf_path)
    if prefix:
        return os.path.join(prefix, "etc", "news.conf")
    return None


# Defaults mirroring the CONF dict in m_news.py — used when no config file exists yet.
_MNEWS_DEFAULTS = {
    "service_nick":       "NewsBot",
    "service_channels":   [],
    "command_prefix":     "!",
    "max_headlines":      5,
    "auto_post_interval": 0,
    "auto_post_channels": [],
    "auto_post_topic":    "world",
    "cache_ttl":          300,
    "fetch_timeout":      15,
}


def _read_mnews_json(conf_path=None):
    """Read etc/news.conf and return its contents merged over defaults."""
    cfg = dict(_MNEWS_DEFAULTS)
    path = _mnews_conf_path(conf_path)
    if path and os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            cfg.update({k: v for k, v in data.items() if k in _MNEWS_DEFAULTS})
        except Exception as e:
            warn(f"Could not read {path}: {e}")
    return cfg


def _write_mnews_json(cfg, conf_path=None):
    """Write cfg dict to etc/news.conf as pretty-printed JSON."""
    path = _mnews_conf_path(conf_path)
    if path is None:
        warn("Cannot determine etc/ path — config not saved.")
        return False
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2)
            fh.write("\n")
        return True
    except Exception as e:
        warn(f"Could not write {path}: {e}")
        return False


def _menu_news_module(conf):
    """Interactive setup and configuration for m_news.py."""
    while True:
        section("m_news.py — In-Process News Module")

        # ── ircd.conf loadmodule status ──────────────────────────────────────
        already_loaded = "m_news.py" in conf.list_python_modules()
        if already_loaded:
            ok("m_news.py is in ircd.conf (loadmodule).")
        else:
            warn("m_news.py is NOT in ircd.conf loadmodule list.")

        # ── locate / read config file ─────────────────────────────────────────
        conf_file = _mnews_conf_path(conf.path)
        cfg = _read_mnews_json(conf.path)
        if conf_file and os.path.isfile(conf_file):
            info(f"Config: {conf_file}")
        elif conf_file:
            info(f"Config: {conf_file}  (will be created on first save)")
        else:
            warn("Cannot determine config path — check installation prefix.")

        def _cv(key):
            v = cfg.get(key, _MNEWS_DEFAULTS.get(key, ""))
            if isinstance(v, list):
                return ", ".join(v) if v else "(none)"
            return str(v)

        print()
        print(f"  {'1)':<4} Bot nick               {_cv('service_nick')}")
        print(f"  {'2)':<4} Auto-join channels     {_cv('service_channels')}")
        print(f"  {'3)':<4} Command prefix         {_cv('command_prefix')}")
        print(f"  {'4)':<4} Max headlines          {_cv('max_headlines')}")
        print(f"  {'5)':<4} Auto-post interval     {_cv('auto_post_interval')} sec  (0 = off)")
        print(f"  {'6)':<4} Auto-post channels     {_cv('auto_post_channels')}")
        print(f"  {'7)':<4} Auto-post topic        {_cv('auto_post_topic')}")
        print(f"  {'8)':<4} Cache TTL              {_cv('cache_ttl')} sec")
        print(f"  {'9)':<4} Fetch timeout          {_cv('fetch_timeout')} sec")
        if not already_loaded:
            print(f"  {'L)':<4} Add loadmodule to ircd.conf")
        print(f"  {'0)':<4} Done")
        print()

        choice = prompt("Choose setting to edit", default="0").strip().lower()

        if choice in ("0", ""):
            break

        if choice == "l" and not already_loaded:
            conf.ensure_loadmodule("m_news.py")
            ok("m_news.py added to ircd.conf.")
            prompt("Press Enter to continue", default="")
            continue

        if choice == "1":
            cfg["service_nick"] = prompt("Bot nick", default=cfg["service_nick"])
        elif choice == "2":
            raw = prompt("Channels (comma-separated, e.g. #news,#lobby)",
                         default=", ".join(cfg["service_channels"]) or "")
            cfg["service_channels"] = [c.strip() for c in raw.split(",") if c.strip()]
        elif choice == "3":
            cfg["command_prefix"] = prompt("Command prefix", default=cfg["command_prefix"])
        elif choice == "4":
            cfg["max_headlines"] = prompt_int("Max headlines per query",
                                              default=cfg["max_headlines"], min_val=1, max_val=15)
        elif choice == "5":
            cfg["auto_post_interval"] = prompt_int("Auto-post interval in seconds (0 = off)",
                                                   default=cfg["auto_post_interval"], min_val=0)
        elif choice == "6":
            raw = prompt("Auto-post channels (comma-separated)",
                         default=", ".join(cfg["auto_post_channels"]) or "")
            cfg["auto_post_channels"] = [c.strip() for c in raw.split(",") if c.strip()]
        elif choice == "7":
            cfg["auto_post_topic"] = prompt("Auto-post topic", default=cfg["auto_post_topic"])
        elif choice == "8":
            cfg["cache_ttl"] = prompt_int("Cache TTL in seconds",
                                          default=cfg["cache_ttl"], min_val=30)
        elif choice == "9":
            cfg["fetch_timeout"] = prompt_int("Fetch timeout in seconds",
                                              default=cfg["fetch_timeout"], min_val=1, max_val=120)
        else:
            warn("Invalid choice.")
            prompt("Press Enter to continue", default="")
            continue

        if _write_mnews_json(cfg, conf.path):
            ok(f"Saved to {conf_file}")
            info("Reload in IRC to apply:  /modunload m_news.py && /modload m_news.py")
        prompt("Press Enter to continue", default="")




def _show_newsd_command_reference():
    print()
    section("NewsBot Command Reference")
    info("Commands (type in any channel the bot is in, or in a PM to NewsBot):")
    print()
    rows = [
        # --- Topic / leaning queries -----------------------------------------
        ("!news",                           "5 world headlines, round-robin across sources"),
        ("!news 10",                        "10 world headlines (N = 1–15 overrides default)"),
        ("!news world",                     "World news from all world-topic sources"),
        ("!news us",                        "US news"),
        ("!news politics",                  "Politics coverage"),
        ("!news tech",                      "Tech: Ars Technica, The Verge, Wired, TechCrunch"),
        ("!news science",                   "Science: Ars, Wired, Scientific American"),
        ("!news business",                  "Business: Reuters, CNBC, WSJ, TechCrunch"),
        ("!news finance",                   "Finance: WSJ, CNBC"),
        ("!news sports",                    "Sports: ESPN, CBS Sports"),
        ("!news health",                    "Health: Scientific American"),
        ("!news environment",               "Environment & climate: The Guardian"),
        ("!news entertainment",             "Entertainment: The Verge"),
        ("!news <topic> center-left",       "Centre-left: NPR, Guardian, NY Times, Wired, Verge"),
        ("!news <topic> center",            "Centrist: AP, Reuters, BBC, Al Jazeera, Politico, Hill"),
        ("!news <topic> center-right",      "Centre-right: Wall Street Journal"),
        ("!news <topic> right",             "Right-leaning: Fox News"),
        # --- Per-source queries ----------------------------------------------
        ("!news ap",                        "AP News only"),
        ("!news reuters",                   "Reuters only"),
        ("!news bbc",                       "BBC World only"),
        ("!news aljazeera",                 "Al Jazeera only"),
        ("!news guardian",                  "The Guardian only"),
        ("!news nyt",                       "NY Times only"),
        ("!news npr",                       "NPR only"),
        ("!news politico",                  "Politico only"),
        ("!news hill",                      "The Hill only"),
        ("!news fox",                       "Fox News only"),
        ("!news ars",                       "Ars Technica only"),
        ("!news verge",                     "The Verge only"),
        ("!news wired",                     "Wired only"),
        ("!news techcrunch",                "TechCrunch only"),
        ("!news sciam",                     "Scientific American only"),
        ("!news wsj",                       "Wall Street Journal only"),
        ("!news cnbc",                      "CNBC only"),
        ("!news espn",                      "ESPN only"),
        ("!news cbssports",                 "CBS Sports only"),
        # --- Utility ---------------------------------------------------------
        ("!sources",                        "List all 19 sources with cache status"),
        ("!sources tech",                   "List tech-topic sources"),
        ("!sources center-left",            "List centre-left sources"),
        ("!newshelp",                       "Show command summary in channel"),
        # --- Oper commands ---------------------------------------------------
        ("!newsjoin #channel",              "[oper] Make bot join #channel"),
        ("!newspart #channel",              "[oper] Make bot leave #channel"),
        ("!newsstatus",                     "[oper] Show per-source cache state (item count, age)"),
        ("!refresh",                        "[oper] Force refresh all sources now"),
        ("!refresh <source>",               "[oper] Force refresh one source (e.g. !refresh bbc)"),
    ]
    for cmd, desc in rows:
        print(f"  {cmd:<40} {desc}")
    print()
    prompt("Press Enter to continue", default="")



# ---------------------------------------------------------------------------
# Discord bridge menu
# ---------------------------------------------------------------------------

def menu_discord(conf):
    section("Discord Bridge")
    info("The Discord bridge relays messages between IRC channels and a Discord")
    info("server (guild).  Each Discord user appears as a phantom IRC client.")
    info("Requires: pip3 install 'websockets>=12.0' 'aiohttp>=3.9'")
    info("See doc/features/discord.txt for full feature documentation.")
    print()

    # Show current config if present.
    existing = conf.get_discord()
    if existing:
        cur_enabled = existing.get('enabled', 'no')
        cur_token   = existing.get('token', '')
        cur_guild   = existing.get('guild_id', '')
        cur_maps    = existing.get('channel_maps', [])
        info(f"Current status: enabled={cur_enabled}")
        if cur_token:
            masked = cur_token[:12] + '...' if len(cur_token) > 12 else cur_token
            info(f"Current token:  {masked}")
        if cur_guild:
            info(f"Current guild:  {cur_guild}")
        for cm in cur_maps:
            info(f"Channel map:    {cm}")
        print()

    enable = prompt_yn("Enable the Discord bridge?", default="yes")
    if not enable:
        conf.upsert_discord(enabled=False)
        ok("Discord bridge disabled")
        return

    print()
    info("Bot token — obtain from https://discord.com/developers/applications")
    info("  Application → Bot → Reset Token.  Always prefix with 'Bot '.")
    info("  Example: Bot MTA5NzA...abc123")
    token = prompt("Bot token (Bot <value>)",
                   default=existing.get('token', '') if existing else None)
    if token and not token.startswith('Bot '):
        token = 'Bot ' + token
        info(f"Prefixed token with 'Bot ': {token[:20]}...")

    print()
    info("Guild ID — right-click the server icon in Discord (Developer Mode)")
    info("  must be enabled) and choose 'Copy Server ID'.")
    guild_id = prompt("Guild (server) ID",
                      default=existing.get('guild_id', '') if existing else None)

    print()
    info("Channel mappings — format: #irc-channel=discord_channel_snowflake_id")
    info("  To get a channel ID: right-click the Discord channel → 'Copy Channel ID'.")
    info("  Enter one mapping per line.  Leave blank when done.")
    maps = []
    existing_maps = (existing.get('channel_maps', []) if existing else [])
    if existing_maps:
        info("Existing mappings (press Enter to keep, or re-enter all):")
        for cm in existing_maps:
            info(f"  {cm}")
        keep = prompt_yn("Keep existing channel mappings unchanged?", default="yes")
        if keep:
            maps = existing_maps
    if not maps:
        while True:
            entry = prompt(
                "#irc-channel=discord_channel_id (blank to finish)",
                default="" if maps else None
            )
            if not entry:
                break
            if '=' not in entry:
                warn("Format must be: #channel-name=discord_channel_snowflake_id")
                continue
            maps.append(entry)
            ok(f"Added: {entry}")

    if not maps:
        warn("No channel mappings configured — the bridge will not relay any messages.")
        warn("Add mappings later by running setup.py again (option 18).")

    conf.upsert_discord(
        enabled=True,
        token=token,
        guild_id=guild_id,
        channel_maps=maps,
    )
    ok("Discord bridge configured")
    print()
    info("Required Discord Developer Portal settings:")
    info("  • Bot permissions: View Channels, Read Message History, Send Messages")
    info("  • Privileged Gateway Intents: Message Content Intent (must be ON)")
    print()
    info("Runtime dependencies (install on the server running ircd):")
    info("  pip3 install 'websockets>=12.0' 'aiohttp>=3.9'")
    print()
    info("New features in this release:")
    info("  • Discord markdown rendered as IRC bold/italic/underline formatting")
    info("  • @mention resolution to IRC nicks")
    info("  • Embed previews: [title: description — url]")
    info("  • Multi-line messages split into separate IRC lines (up to 10)")
    info("  • Typing indicators forwarded in both directions")


# ---------------------------------------------------------------------------
# Spam filter menu
# ---------------------------------------------------------------------------

def menu_spamfilters(conf):
    """Interactive menu for managing spamfilter{} blocks in ircd.conf.

    Provides full management of the content-based spam filter module
    (m_spamfilter): global settings (threshold, exemptions) and per-rule
    blocks (glob/regex patterns, targets, actions, scoring).

    Runtime rules added via the IRC SPAMFILTER command are NOT stored in
    ircd.conf and are not managed here — they live only in server memory.
    """
    while True:
        section("Spam Filter (m_spamfilter)")
        info("Static rules are stored in ircd.conf and reloaded on REHASH.")
        info("Runtime rules added via /SPAMFILTER ADD are not managed here.")
        print()

        # Show current state.
        settings = conf.get_spamfilter_settings()
        rules    = conf.list_spamfilter_rules()
        if settings:
            info(f"Settings : threshold={settings['threshold']}  "
                 f"exempt_opers={settings['exempt_opers']}  "
                 f"exempt_registered={settings['exempt_registered']}")
        else:
            info("Settings : (using defaults — threshold=100, exempt_opers=yes)")
        info(f"Rules    : {len(rules)} defined")
        if rules:
            for i, r in enumerate(rules, 1):
                tag = f"[{r['type']}/{r['target']}/{r['action']}/score={r['score']}]"
                print(f"    {i:>2}. {tag:38s}  {r['match']}")
        print()
        print("  1) Edit global settings  (threshold, oper/registered exemptions)")
        print("  2) Add rule")
        print("  3) Remove rule")
        print("  4) List rules (full detail)")
        print("  0) Back")

        choice = prompt("Choice", default="0", choices=["0","1","2","3","4"])
        if choice == "0":
            break

        elif choice == "1":
            subsection("Global Spam Filter Settings")
            cur = settings or {}
            info("Threshold: total score required to trigger an action.")
            info("  Each matching rule contributes its score.  Only when the")
            info("  combined score reaches this value does the server act.")
            threshold = prompt_int("Threshold", default=cur.get('threshold', 100),
                                   min_val=1, max_val=10000)
            print()
            exempt_opers = prompt_yn(
                "Exempt IRC operators from filtering?",
                default="yes" if cur.get('exempt_opers', 'yes') == 'yes' else "no")
            exempt_registered = prompt_yn(
                "Exempt services-authenticated users?",
                default="yes" if cur.get('exempt_registered', 'no') == 'yes' else "no")
            conf.upsert_spamfilter_settings(
                threshold=threshold,
                exempt_opers=exempt_opers,
                exempt_registered=exempt_registered)
            ok("Global spam filter settings saved")

        elif choice == "2":
            subsection("Add Spam Filter Rule")

            match = prompt("Match pattern")
            if not match:
                warn("Pattern cannot be empty."); continue
            print()

            print("  Pattern type:")
            print("  1) glob   — simple wildcards (* any sequence, ? one char)")
            print("  2) regex  — POSIX extended regular expression (case-insensitive)")
            type_ch = prompt("Type", default="1", choices=["1","2"])
            type_ = "glob" if type_ch == "1" else "regex"
            print()

            print("  Target:")
            print("  1) all      — channel PRIVMSG, private PRIVMSG, and NOTICE")
            print("  2) channel  — channel PRIVMSG only")
            print("  3) private  — private PRIVMSG only")
            print("  4) notice   — NOTICE only")
            tgt_ch = prompt("Target", default="1", choices=["1","2","3","4"])
            target = {"1": "all", "2": "channel", "3": "private", "4": "notice"}[tgt_ch]
            print()

            print("  Action when triggered:")
            print("  1) block  — drop message; sender gets 404 error")
            print("  2) warn   — let message through; notify opers via snomask")
            print("  3) kill   — disconnect the sender")
            print("  4) kline  — add 1-hour temp K-line and disconnect sender")
            act_ch = prompt("Action", default="1", choices=["1","2","3","4"])
            action = {"1": "block", "2": "warn", "3": "kill", "4": "kline"}[act_ch]
            print()

            reason = prompt("Reason (shown to opers/in logs, optional)", default="")
            score  = prompt_int("Score (1–10000, default 100)", default=100,
                                min_val=1, max_val=10000)

            conf.add_spamfilter_rule(
                match=match, type_=type_, target=target,
                action=action, reason=reason, score=score)
            ok(f"Rule added: [{type_}/{target}/{action}/score={score}]  {match}")
            info("Changes take effect after REHASH or server restart.")

        elif choice == "3":
            rules = conf.list_spamfilter_rules()
            if not rules:
                info("No rules defined."); continue
            print()
            for i, r in enumerate(rules, 1):
                print(f"    {i:>2}. [{r['type']}/{r['target']}/{r['action']}]  {r['match']}")
            print()
            idx = prompt_int("Rule number to remove (0 to cancel)",
                             default=0, min_val=0, max_val=len(rules))
            if idx == 0:
                continue
            r = rules[idx - 1]
            if prompt_yn(f"Remove rule {idx} ({r['match']})?", default="no"):
                removed = conf.remove_spamfilter_rule(r['match'])
                ok(f"Removed {removed} rule(s) matching \"{r['match']}\"")

        elif choice == "4":
            rules = conf.list_spamfilter_rules()
            if not rules:
                info("No rules defined.")
                continue
            print()
            for i, r in enumerate(rules, 1):
                print(f"  Rule {i}:")
                print(f"    match  = \"{r['match']}\"")
                print(f"    type   = {r['type'] or '(default: glob)'}")
                print(f"    target = {r['target'] or '(default: all)'}")
                print(f"    action = {r['action'] or '(default: block)'}")
                print(f"    score  = {r['score']}")
                if r['reason']:
                    print(f"    reason = \"{r['reason']}\"")
                print()


# ---------------------------------------------------------------------------
# DNSBL + iplist connection-filtering menu
# ---------------------------------------------------------------------------

def menu_dnsbl_iplist(conf):
    """Interactive menu for managing dnsbl{} and iplist{} blocks."""
    while True:
        section("Connection Filtering — DNSBL & IP Blocklists")

        dnsbl_blocks  = conf.list_dnsbl_blocks()
        iplist_blocks = conf.list_iplist_blocks()

        print(f"  DNSBL zones  : {len(dnsbl_blocks)}")
        for b in dnsbl_blocks:
            tag = "" if b.get('enabled', 'yes') == 'yes' else " [disabled]"
            print(f"    • {b['host']}  action={b.get('action','reject')}{tag}")
        print()
        print(f"  IP blocklists: {len(iplist_blocks)}")
        for b in iplist_blocks:
            tag = "" if b.get('enabled', 'yes') == 'yes' else " [disabled]"
            name = b.get('name') or b['url']
            print(f"    • {name}  action={b.get('action','reject')}{tag}")
        print()
        print("  1) Add DNSBL zone")
        print("  2) Remove DNSBL zone")
        print("  3) Add IP blocklist (iplist)")
        print("  4) Remove IP blocklist")
        print("  5) List all (detailed)")
        print("  0) Back")
        print()
        choice = prompt("Choice", default="0", choices=["0","1","2","3","4","5"])

        if choice == "0":
            break

        elif choice == "1":
            subsection("Add DNSBL zone")
            info("Do NOT use e-mail spam lists for IRC.  Use IRC-specific lists only.")
            info("Examples: rbl.efnetrbl.org, drone.abuse.ch, tor.dnsbl.sectoor.de")
            host = prompt("DNSBL zone hostname")
            if not host:
                warn("No hostname entered — cancelled.")
                continue
            type_ = prompt("Address type", default="ipv4",
                           choices=["ipv4", "ipv6", "ipv4, ipv6"])
            reason = prompt(
                "reject_reason (use ${ip}, ${host}, ${nick}, ${dnsbl-host})",
                default=f"${{nick}}, your IP (${{ip}}) is listed in ${{dnsbl-host}}. "
                        f"Contact your ISP or see https://mxtoolbox.com/SuperTool.aspx?action=blacklist%3a${{ip}}"
            )
            action = prompt("Action on hit", default="reject",
                            choices=["reject", "warn", "kline"])
            duration = None
            if action == "kline":
                duration = prompt("K-line duration", default="1 hour")
            log = prompt_yn("Send oper notice (SNO_REJ) on hit?", default="yes")
            enabled = prompt_yn("Enable this zone?", default="yes")
            conf.add_dnsbl_block(
                host=host, type_=type_, reject_reason=reason,
                action=action, duration=duration, log=log, enabled=enabled,
            )
            conf.save()
            ok(f"DNSBL zone '{host}' added.")

        elif choice == "2":
            if not dnsbl_blocks:
                warn("No DNSBL zones configured.")
                continue
            subsection("Remove DNSBL zone")
            hosts = [b['host'] for b in dnsbl_blocks]
            for i, h in enumerate(hosts, 1):
                print(f"  {i}) {h}")
            idx = prompt_int("Zone number to remove (0=cancel)", default=0,
                             min_val=0, max_val=len(hosts))
            if idx == 0:
                continue
            host = hosts[idx - 1]
            if prompt_yn(f"Remove dnsbl zone '{host}'?", default="no"):
                n = conf.remove_dnsbl_block(host)
                conf.save()
                ok(f"Removed {n} dnsbl block(s) for '{host}'.")

        elif choice == "3":
            subsection("Add IP blocklist (iplist)")
            info("iplist downloads a plain-text CIDR file and checks IPs in-memory,")
            info("before any DNS queries — extremely fast, no round-trip overhead.")
            info("")
            info("Format: one CIDR or bare IP per line.  Lines starting with # are comments.")
            info("Example lists:")
            info("  Spamhaus DROP  : https://www.spamhaus.org/drop/drop.txt")
            info("  Firehol Level1 : https://raw.githubusercontent.com/ktsaou/blocklist-ipsets/master/firehol_level1.netset")
            print()
            url = prompt("URL of the CIDR blocklist")
            if not url:
                warn("No URL entered — cancelled.")
                continue
            name = prompt("Short name for this list (shown in oper notices)",
                          default="")
            reason = prompt(
                "reject_reason",
                default=f"${{nick}}, your IP (${{ip}}) is on a local blocklist."
            )
            action = prompt("Action on match", default="reject",
                            choices=["reject", "warn", "kline"])
            duration = None
            if action == "kline":
                duration = prompt("K-line duration", default="1 hour")
            refresh = prompt_int("Refresh interval in seconds (0=once only)",
                                 default=3600, min_val=0)
            log = prompt_yn("Send oper notice on match?", default="yes")
            enabled = prompt_yn("Enable this list?", default="yes")
            conf.add_iplist_block(
                url=url, name=name, reject_reason=reason,
                action=action, duration=duration, refresh=refresh,
                log=log, enabled=enabled,
            )
            conf.save()
            ok(f"IP blocklist added: {url}")

        elif choice == "4":
            if not iplist_blocks:
                warn("No IP blocklists configured.")
                continue
            subsection("Remove IP blocklist")
            urls = [b['url'] for b in iplist_blocks]
            names = [b.get('name') or b['url'] for b in iplist_blocks]
            for i, n in enumerate(names, 1):
                print(f"  {i}) {n}")
            idx = prompt_int("List number to remove (0=cancel)", default=0,
                             min_val=0, max_val=len(urls))
            if idx == 0:
                continue
            url = urls[idx - 1]
            if prompt_yn(f"Remove iplist '{names[idx-1]}'?", default="no"):
                n = conf.remove_iplist_block(url)
                conf.save()
                ok(f"Removed {n} iplist block(s).")

        elif choice == "5":
            subsection("DNSBL zones (detailed)")
            if dnsbl_blocks:
                for b in dnsbl_blocks:
                    print(f"  host          = {b.get('host', '?')}")
                    print(f"  type          = {b.get('type', 'ipv4')}")
                    if 'matches' in b:
                        print(f"  matches       = {b['matches']}")
                    print(f"  action        = {b.get('action', 'reject')}")
                    if 'duration' in b:
                        print(f"  duration      = {b['duration']}")
                    print(f"  log           = {b.get('log', 'yes')}")
                    print(f"  enabled       = {b.get('enabled', 'yes')}")
                    print()
            else:
                info("No DNSBL zones configured.")
            subsection("IP blocklists (detailed)")
            if iplist_blocks:
                for b in iplist_blocks:
                    print(f"  url           = {b.get('url', '?')}")
                    if 'name' in b:
                        print(f"  name          = {b['name']}")
                    print(f"  action        = {b.get('action', 'reject')}")
                    if 'duration' in b:
                        print(f"  duration      = {b['duration']}")
                    print(f"  refresh       = {b.get('refresh', '3600')} s")
                    print(f"  log           = {b.get('log', 'yes')}")
                    print(f"  enabled       = {b.get('enabled', 'yes')}")
                    print()
            else:
                info("No IP blocklists configured.")
            input("  Press Enter to continue…")


def _build_warn_missing_features(build_dir):
    """Read meson introspection data after configure and warn about any
    optional features that were not detected (Python embed, GeoIP, etc.)."""
    import json
    summary_path = os.path.join(build_dir, "meson-info", "intro-buildoptions.json")
    if not os.path.isfile(summary_path):
        return
    try:
        with open(summary_path) as f:
            opts = {o["name"]: o for o in json.load(f)}
    except Exception:
        return

    python_val = opts.get("python", {}).get("value", "auto")
    geoip_val  = opts.get("geoip",  {}).get("value", "auto")

    # Read the generated setup.h to see what was actually enabled.
    # Meson writes it to <build_dir>/include/setup.h (from include/setup.h.meson).
    have_python = False
    have_geoip  = False
    for candidate in (
        os.path.join(build_dir, "include", "setup.h"),
        os.path.join(build_dir, "setup.h"),
        os.path.join(build_dir, "config.h"),
    ):
        if os.path.isfile(candidate):
            try:
                with open(candidate) as _fh:
                    cfg_text = _fh.read()
                have_python = "HAVE_PYTHON3"   in cfg_text
                have_geoip  = "HAVE_MAXMINDDB" in cfg_text
            except Exception:
                pass
            break

    if not have_python:
        print()
        warn("Python 3 module support was NOT compiled in.")
        warn("pymod.c requires Python 3 embed headers.  On Arch:  (already included in 'python')")
        warn("Make sure pkg-config can find python3-embed:")
        warn("  pkg-config --exists python3-embed && echo ok")
        warn("Then rerun the wizard to rebuild with Python support.")

    if not have_geoip:
        print()
        warn("GeoIP (libmaxminddb) support was NOT compiled in.")
        warn("Install libmaxminddb and rebuild, or set -Dgeoip=disabled to suppress this.")


# ---------------------------------------------------------------------------
# Keep-alive menu
# ---------------------------------------------------------------------------

def menu_keepalive(conf):
    section("Keep-Alive (Crontab)")
    info("Install a crontab entry that restarts Ophion if it crashes.")
    run_as = prompt("Run server as user", default="daemon")
    setup_keepalive_crontab(conf.path, run_as=run_as)


# ---------------------------------------------------------------------------
# Build & install wizard
# ---------------------------------------------------------------------------

def _prompt_build_type(default="release"):
    """Ask the user which Meson buildtype to use.  Returns the buildtype string."""
    print()
    subsection("Build Type")
    print("  Select the Meson build type:")
    print("  1) release          — fully optimised, no debug symbols (recommended for production)")
    print("  2) debugoptimized   — optimised + debug symbols, good for profiling")
    print("  3) debug            — no optimisation, full debug info (for development)")
    print()
    choice = prompt("Build type", default="1", choices=["1", "2", "3"])
    return {"1": "release", "2": "debugoptimized", "3": "debug"}[choice]


def menu_build_install(prefix=None, build_type=None):
    """
    Compile Ophion from source and install it.

    Covers:
      • Platform detection and privilege escalation (sudo / doas / pfexec)
      • Dependency check — show what is missing, offer to install it
        (or print the install command and exit so the user can run it
        manually)
      • Install location: home directory (~/ircd) or system-wide
      • Build type: release / debugoptimized / debug
      • meson setup → meson compile → meson install
    """
    section("Build & Install Ophion")

    os_type, distro, pkg_manager, sudo_cmd = _detect_platform()
    info(f"Platform  : {os_type} / {distro}")
    info(f"Pkg mgr   : {pkg_manager or 'unknown'}")
    if sudo_cmd:
        info(f"Escalation: {sudo_cmd}")
    elif os.geteuid() == 0:
        info("Running as root — no privilege escalation needed.")
    else:
        warn("No sudo/doas/pfexec found.  Some steps may require manual root access.")
    print()

    # ---- Dependency check --------------------------------------------------
    all_ok, missing = show_dep_status()
    if not all_ok:
        install_missing_deps(missing, pkg_manager, sudo_cmd)
        # Re-check after attempted install
        all_ok2, still_missing = check_deps()
        if still_missing:
            warn(f"Still missing: {', '.join(sorted(still_missing))}")
            if not prompt_yn("Continue anyway (build may fail)?", default="no"):
                return

    # ---- Source tree -------------------------------------------------------
    src_root = _detect_source_root()
    if not src_root:
        err("Ophion source tree not found.")
        err("Run this script from inside the source directory:")
        err("  cd /path/to/ophion  &&  python3 tools/setup.py --build")
        return
    ok(f"Source root: {src_root}")

    # ---- Install prefix ----------------------------------------------------
    if prefix is None:
        print()
        info("Choose an installation prefix:")
        info("  Home (~/ircd)    — no root needed; dedicated ircd directory.")
        info("  System (/usr/local) — needs root/sudo; accessible to all users.")
        print()
        print("  1) Home directory  ~/ircd       (recommended)")
        print("  2) System-wide     /usr/local")
        print("  3) Custom prefix")
        pchoice = prompt("Install location", default="1", choices=["1", "2", "3"])
        if pchoice == "1":
            prefix = os.path.expanduser("~/ircd")
        elif pchoice == "2":
            prefix = "/usr/local"
        else:
            prefix = prompt("Prefix path", default="/opt/ophion")
    ok(f"Prefix: {prefix}")

    # ---- Build type --------------------------------------------------------
    if build_type is None:
        build_type = _prompt_build_type(default="release")
    ok(f"Build type: {build_type}")

    # ---- meson setup -------------------------------------------------------
    build_dir = os.path.join(src_root, "build")
    meson = shutil.which("meson")
    if not meson:
        err("meson not found — cannot configure.")
        return

    print()
    info("Configuring with Meson…")
    meson_cmd = [meson, "setup", build_dir, f"--prefix={prefix}", f"--buildtype={build_type}"]
    if os.path.exists(build_dir):
        meson_cmd.append("--wipe")
    info("Running: " + " ".join(meson_cmd))
    r = subprocess.run(meson_cmd, cwd=src_root)
    if r.returncode != 0:
        err("Meson configure failed.  Fix the errors above and try again.")
        return
    ok("Meson configuration complete.")

    # ---- Check what meson actually detected --------------------------------
    _build_warn_missing_features(build_dir)

    # ---- ninja build -------------------------------------------------------
    print()
    info("Compiling (this may take a few minutes)…")
    ninja = shutil.which("ninja") or shutil.which("ninja-build")
    if not ninja:
        err("ninja not found — cannot build.")
        return

    jobs = str(max(1, (os.cpu_count() or 2)))
    r = subprocess.run([ninja, "-C", build_dir, "-j", jobs])
    if r.returncode != 0:
        err("Build failed.  Check the output above.")
        return
    ok("Build successful!")

    # ---- meson install -----------------------------------------------------
    print()
    if not prompt_yn("Install Ophion to " + prefix + " now?", default="yes"):
        ok(f"Build complete.  Install manually with:  meson install -C {build_dir}")
        return

    needs_root = not prefix.startswith(os.path.expanduser("~"))
    if needs_root and os.geteuid() != 0:
        if not sudo_cmd:
            warn(f"Need root to install to {prefix} but no sudo/doas found.")
            warn(f"Install manually:  sudo meson install -C {build_dir}")
            return
        r = _run_elevated([meson, "install", "-C", build_dir], sudo_cmd)
    else:
        r = subprocess.run([meson, "install", "-C", build_dir])

    if r is None or r.returncode != 0:
        err("Install failed.  Check the output above.")
        return

    ok(f"Ophion installed to {prefix}")
    ok(f"  Binary  : {prefix}/bin/ophion")
    ok(f"  Config  : {prefix}/etc/ircd.conf")
    ok(f"  Modules : {prefix}/modules/")
    print()
    info(f"Start the server:")
    info(f"  {prefix}/bin/ophion -configfile {prefix}/etc/ircd.conf")


# ---------------------------------------------------------------------------
# Load balancer / PROXY protocol v2 wizard
# ---------------------------------------------------------------------------

def menu_loadbalancer(conf):
    """
    Step-by-step wizard for deploying Ophion behind a load balancer
    using the PROXY protocol v2.
    """
    section("Load Balancer / PROXY Protocol v2 Setup")

    info("PROXY protocol v2 lets a load balancer forward the real client IP")
    info("to Ophion.  All D-line, throttle, WHOIS, auth, and UID propagation")
    info("checks then use the real client address rather than the LB's IP.")
    print()

    print("  Choose your load balancer platform:")
    print("  1) AWS Network Load Balancer (NLB)   — native PROXY v2 per target group")
    print("  2) HAProxy                           — send-proxy-v2 directive")
    print("  3) Azure Application Gateway + HAProxy — HAProxy intermediary")
    print("  4) Other / manual                    — enter trusted IPs yourself")
    print("  0) Back")

    plat = prompt("Platform", default="1", choices=["0", "1", "2", "3", "4"])
    if plat == "0":
        return

    # ---- Step 1: ports -----------------------------------------------------
    print()
    subsection("Step 1: Proxy Listener Port(s)")
    info("Which port(s) will receive forwarded connections from the load balancer?")
    info("Configure one port per listener block.  Common choices:")
    info("  6667 — plain IRC (TLS terminated at the LB, or no TLS)")
    info("  6697 — TLS IRC  (TLS pass-through with AWS NLB / HAProxy)")
    info("  8080 — WebSocket (ws:// or wss:// clients)")
    print()

    # Detect IPs once up-front so the list is shown consistently
    _lb_ips = _get_local_ips()

    ports = []
    while True:
        p = prompt_int("Port (0 to stop adding ports)", default=0,
                       min_val=0, max_val=65535)
        if p == 0:
            if not ports:
                warn("At least one port is required.")
                continue
            break
        # Bind address(es) for this port
        print()
        info("Which IP address(es) should this port listen on?")
        info("  Choose 'all interfaces' unless you need to isolate traffic to")
        info("  a specific NIC (e.g. a private LAN interface facing the LB).")
        lb_hosts = _prompt_bind_address(f"Bind address for port {p}")
        tls   = prompt_yn(f"  TLS/SSL on port {p}?",    default="no")
        wsock = prompt_yn(f"  WebSocket on port {p}?",  default="no")
        for host in lb_hosts:
            ports.append((p, host, tls, wsock))
        bind_desc = " on " + ", ".join(h for h in lb_hosts if h) \
                    if any(h is not None for h in lb_hosts) else " (all interfaces)"
        ok(f"Added port {p}{bind_desc}" +
           (" [TLS]" if tls else "") + (" [wsock]" if wsock else ""))
        if not prompt_yn("Add another port?", default="no"):
            break

    # ---- Step 2: trusted proxy IPs ----------------------------------------
    print()
    subsection("Step 2: Trusted Proxy IP Addresses")

    if plat == "1":
        info("AWS NLB: find your NLB's private subnet CIDRs in the AWS Console.")
        info("  EC2 → Load Balancers → <your NLB> → Network mapping")
        info("  Each availability zone uses its own subnet (e.g. 10.0.1.0/24).")
        info("  Add every subnet CIDR that the NLB forwards traffic from.")
    elif plat == "2":
        info("HAProxy: enter the IP or CIDR of your HAProxy server(s).")
        info("  Single host:  192.168.1.5/32")
        info("  Subnet:       192.168.1.0/24")
    elif plat == "3":
        info("Azure + HAProxy: enter the private IP(s) of your HAProxy VMs.")
        info("  Typically within your Azure VNet CIDR, e.g. 10.1.0.10/32.")
    else:
        info("Enter the IP address(es) or CIDR range(s) of your load balancer(s).")
        info("  Examples:  10.0.0.0/8   172.16.0.5/32   192.168.1.0/24")

    print()
    trusted_cidrs = []
    while True:
        cidr = prompt(
            "CIDR or IP (blank to finish)",
            default=""
        )
        if not cidr:
            break
        if not re.match(r'^[\d:a-fA-F./]+$', cidr):
            warn(f"'{cidr}' does not look like a valid IP/CIDR — skipping.")
            continue
        trusted_cidrs.append(cidr)
        ok(f"Added: {cidr}")

    if not trusted_cidrs:
        warn("No trusted IPs added.  Connections to the proxy listener(s) will")
        warn("be rejected until you add entries to proxy_trusted {} in ircd.conf.")
        if not prompt_yn("Continue configuring the listener(s) anyway?", default="no"):
            return

    # ---- Step 3: apply to config ------------------------------------------
    print()
    subsection("Step 3: Writing Configuration")

    for port, host, tls, wsock in ports:
        conf.upsert_listen(port, host=host, tls=tls, proxy=True, wsock=wsock)
        bind_desc = f" on {host}" if host else ""
        ok(f"proxy listener port {port}{bind_desc}" +
           (" [ssl]" if tls else "") + (" [wsock]" if wsock else ""))

    conf.upsert_proxy_trusted(trusted_cidrs)
    if trusted_cidrs:
        ok(f"proxy_trusted block: {len(trusted_cidrs)} CIDR(s) added")

    # ---- Step 4: platform-specific instructions ---------------------------
    print()
    subsection("Step 4: Platform Instructions")

    if plat == "1":
        print()
        print("  AWS Network Load Balancer setup steps:")
        print("  ──────────────────────────────────────")
        print("  1. EC2 Console → Load Balancers → Create load balancer")
        print("     Choose: Network Load Balancer (not ALB)")
        print("  2. Add a TCP listener for each IRC port (6667, 6697, etc.)")
        print("  3. Create a target group:")
        print("     Protocol = TCP   Port = <your IRC port>")
        print("  4. Target group → Attributes → Enable PROXY Protocol v2")
        print("  5. Register your Ophion instance as a target")
        print("  6. Security group / NACL: allow NLB subnet CIDRs → IRC port")
        print("  7. REHASH Ophion (or restart) — the proxy listener is now active")
        print()
        print("  TLS note: for TLS pass-through (certfp auth works) use TCP mode")
        print("  and configure ssl=yes on the Ophion listener.  For TLS termination")
        print("  at the LB (no certfp), use TLS on the NLB listener only.")

    elif plat == "2":
        print()
        print("  HAProxy configuration snippet (haproxy.cfg):")
        print("  ─────────────────────────────────────────────")
        for port, host, tls, wsock in ports:
            bind_addr = host if host else "*"
            label = f"irc_{port}"
            print(f"  frontend {label}")
            print(f"      bind {bind_addr}:{port}" + (" ssl crt /etc/ssl/ophion.pem" if tls else ""))
            print(f"      default_backend {label}_backend")
            print()
            print(f"  backend {label}_backend")
            print(f"      server ophion1 <OPHION_HOST>:{port} send-proxy-v2" +
                  (" ssl verify none" if tls else ""))
            print()
        print("  Replace <OPHION_HOST> with your Ophion server's IP or hostname.")
        print("  Restart HAProxy after editing: systemctl restart haproxy")

    elif plat == "3":
        print()
        print("  Azure Application Gateway + HAProxy architecture:")
        print("  ─────────────────────────────────────────────────")
        print("  Internet → Azure App Gateway (TCP/TLS listener)")
        print("           → HAProxy VM (send-proxy-v2)")
        print("           → Ophion (proxy=yes listener)")
        print()
        print("  Azure App Gateway:")
        print("  1. Create a Backend Pool pointing to your HAProxy VM(s).")
        print("  2. Create a TCP Listener on port 6697 (or your TLS port).")
        print("  3. Create a Routing Rule: listener → backend pool.")
        print()
        print("  HAProxy VM snippet:")
        for port, host, tls, wsock in ports:
            bind_addr = host if host else "*"
            print(f"      bind {bind_addr}:{port}")
            print(f"      server ophion1 <OPHION_PRIVATE_IP>:{port} send-proxy-v2")
        print()
        print("  Add the HAProxy VM private IP(s) to proxy_trusted {} in ircd.conf.")

    else:
        print()
        info("Generic: configure your proxy to send PROXY v2 headers to Ophion.")
        info("Only connections from the IPs you entered will be accepted.")

    print()
    info("Save the configuration (option 12 in the main menu) and then:")
    info("  REHASH (if Ophion is running) or restart the server.")
    info("Verify: check ircd.log for 'PROXY v2' entries on new connections.")


# ---------------------------------------------------------------------------
# Other Setups submenu
# ---------------------------------------------------------------------------

def menu_other_setups(conf):
    """Submenu for specialised/advanced setups not part of the main wizard."""
    while True:
        section("Other Setups")
        print("   1) Load balancer / PROXY protocol v2")
        print("      (AWS NLB, HAProxy, Azure — step-by-step)")
        print()
        print("   0) Back to main menu")
        print()
        choice = prompt("Choice", default="0", choices=["0", "1"])
        if choice == "0":
            return
        elif choice == "1":
            menu_loadbalancer(conf)


# ---------------------------------------------------------------------------
# Listen block editor
# ---------------------------------------------------------------------------

def menu_edit_listeners(conf):
    """
    Show all current listen{} blocks and offer to add, remove, or edit them.
    Also manages the proxy_trusted{} block.
    """
    while True:
        section("Listen Block Editor")

        # Parse existing listen blocks (simple regex — good enough for display)
        blocks = re.findall(
            r'listen\s*\{([^}]*)\}', conf.text, re.DOTALL | re.IGNORECASE
        )
        print(f"  {len(blocks)} listener(s) currently defined:\n")
        for i, b in enumerate(blocks, 1):
            port_m = re.search(r'port\s*=\s*(\d+)', b, re.IGNORECASE)
            host_m = re.search(r'host\s*=\s*"([^"]+)"', b, re.IGNORECASE)
            port   = port_m.group(1) if port_m else "?"
            host   = host_m.group(1) if host_m else "*"
            flags  = []
            if re.search(r'ssl\s*=\s*yes', b, re.IGNORECASE):    flags.append("TLS")
            if re.search(r'wsock\s*=\s*yes', b, re.IGNORECASE):  flags.append("wsock")
            if re.search(r'proxy\s*=\s*yes', b, re.IGNORECASE):  flags.append("proxy")
            if re.search(r'defer_accept', b, re.IGNORECASE):      flags.append("defer_accept")
            flag_str = "  [" + " ".join(flags) + "]" if flags else ""
            sni_m  = re.search(r'sni_name\s*=\s*"([^"]+)"', b, re.IGNORECASE)
            motd_m = re.search(r'motd_file\s*=\s*"([^"]+)"', b, re.IGNORECASE)
            sni_str  = f"  SNI:{sni_m.group(1)}"   if sni_m  else ""
            motd_str = f"  MOTD:{motd_m.group(1)}" if motd_m else ""
            print(f"    {i}) {host}:{port}{flag_str}{sni_str}{motd_str}")

        # proxy_trusted
        pt = re.search(r'proxy_trusted\s*\{([^}]*)\}', conf.text,
                       re.DOTALL | re.IGNORECASE)
        if pt:
            cidrs = re.findall(r'ip\s*=\s*"([^"]+)"', pt.group(1))
            print(f"\n  proxy_trusted block: {', '.join(cidrs) or 'empty'}")
        else:
            print("\n  proxy_trusted block: not defined")

        print()
        print("  1) Add a new listener")
        print("  2) Remove a listener")
        print("  3) Edit proxy_trusted IPs")
        print("  0) Back")

        choice = prompt("Choice", default="0", choices=["0", "1", "2", "3"])

        if choice == "0":
            break

        elif choice == "1":
            subsection("Add Listener")
            port  = prompt_int("Port", min_val=1, max_val=65535)

            # --- Bind address(es) -------------------------------------------
            hosts = _prompt_bind_address("Bind address for this port")
            if any(h is not None for h in hosts):
                ok(f"Will bind port {port} to: {', '.join(h for h in hosts if h is not None)}.")
            else:
                ok(f"Will bind port {port} to all interfaces.")

            # --- Flags ------------------------------------------------------
            tls   = prompt_yn("Enable TLS (ssl=yes)?",         default="no")
            proxy = prompt_yn("Enable PROXY protocol v2?",     default="no")
            wsock = prompt_yn("Enable WebSocket (wsock=yes)?", default="no")

            ssl_cert = ssl_key = sni_name = motd_file = None
            if tls and prompt_yn("Per-listener TLS certificate (SNI)?", default="no"):
                ssl_cert = prompt("Path to certificate file (PEM)")
                ssl_key  = prompt("Path to private key file (PEM)")
                sni_name = prompt("SNI hostname (e.g. irc.example.com)",
                                  default="") or None
                if sni_name and prompt_yn("Per-listener MOTD for this SNI hostname?", default="no"):
                    motd_file = prompt("Path to MOTD file", default="") or None

            for host in hosts:
                conf.upsert_listen(port, host=host, tls=tls, proxy=proxy, wsock=wsock,
                                   ssl_cert=ssl_cert, ssl_key=ssl_key, sni_name=sni_name,
                                   motd_file=motd_file)
            bind_desc = " bound to " + ", ".join(h for h in hosts if h) \
                        if any(h is not None for h in hosts) else " (all interfaces)"
            ok(f"Listener on port {port}{bind_desc} added.")
            if proxy:
                info("Remember to add the load balancer IP(s) to proxy_trusted {}.")
                info("Use option 3 in this menu, or run the load balancer wizard.")

        elif choice == "2":
            if not blocks:
                info("No listeners defined.")
                continue
            # Re-parse to find port numbers for the prompt
            ports_list = []
            for b in blocks:
                m = re.search(r'port\s*=\s*(\d+)', b, re.IGNORECASE)
                ports_list.append(m.group(1) if m else "?")
            port_str = prompt("Port to remove",
                              choices=list(dict.fromkeys(ports_list)))
            confirm = prompt_yn(f"Remove listen block for port {port_str}?",
                                default="no")
            if confirm:
                conf.text = re.sub(
                    rf'listen\s*\{{[^}}]*port\s*=\s*{re.escape(port_str)}\s*;[^}}]*\}};?\s*',
                    '', conf.text, flags=re.DOTALL | re.IGNORECASE
                )
                ok(f"Listen block for port {port_str} removed.")

        elif choice == "3":
            subsection("Edit proxy_trusted IPs")
            pt2 = re.search(r'proxy_trusted\s*\{([^}]*)\}', conf.text,
                            re.DOTALL | re.IGNORECASE)
            existing_cidrs = []
            if pt2:
                existing_cidrs = re.findall(r'ip\s*=\s*"([^"]+)"', pt2.group(1))
            if existing_cidrs:
                print("  Current entries:")
                for c in existing_cidrs:
                    print(f"    • {c}")
                print()

            print("  1) Add a CIDR")
            print("  2) Remove all and re-enter")
            print("  0) Back")
            sub = prompt("Choice", default="0", choices=["0", "1", "2"])

            if sub == "1":
                new_cidr = prompt("IP or CIDR to add (e.g. 10.0.1.0/24)")
                if re.match(r'^[\d:a-fA-F./]+$', new_cidr):
                    existing_cidrs.append(new_cidr)
                    conf.upsert_proxy_trusted(existing_cidrs)
                    ok(f"Added {new_cidr}")
                else:
                    warn("Invalid CIDR format — not added.")
            elif sub == "2":
                new_list = []
                info("Enter new CIDRs one per line.  Blank line to finish.")
                while True:
                    c = prompt("CIDR (blank to finish)", default="")
                    if not c:
                        break
                    if re.match(r'^[\d:a-fA-F./]+$', c):
                        new_list.append(c)
                        ok(f"  added {c}")
                    else:
                        warn(f"Invalid: {c}")
                conf.upsert_proxy_trusted(new_list)
                ok(f"proxy_trusted updated with {len(new_list)} CIDR(s).")


# ---------------------------------------------------------------------------
# Quick rebuild (after git pull)
# ---------------------------------------------------------------------------

def _read_build_prefix(build_dir):
    """Return the install prefix stored in an existing meson build directory."""
    opts_file = os.path.join(build_dir, "meson-info", "intro-buildoptions.json")
    if not os.path.exists(opts_file):
        return None
    try:
        with open(opts_file) as f:
            for opt in json.load(f):
                if opt.get("name") == "prefix":
                    return opt.get("value")
    except Exception:
        pass
    return None


def menu_run_tests(conf=None):
    """
    Run the Ophion test suite against a live server or as a dry unit test run.

    Options
    -------
    1) Unit tests  (meson test) — runs all registered unit and integration
       tests in the existing build directory; no live server required.
    2) Smoke test (smoketest.sh) — builds from source tarball, runs ircd in
       temp dir, checks basic IRC operations.  Requires a tarball argument.
    3) Stress test (test_stress.py) — comprehensive 155-section live stress
       test against a running ircd on 127.0.0.1:16667.  Server must be running.
    """
    import subprocess

    section("Run Test Suite")

    src_root = _detect_source_root()
    build_dir = os.path.join(src_root or ".", "build") if src_root else None

    print("  Select a test type:")
    print("  1) Unit tests          (meson test — no live server needed)")
    print("  2) Smoke test          (smoketest.sh — builds from tarball)")
    print("  3) Stress test         (test_stress.py — requires live ircd on :16667)")
    print("  0) Back")
    print()

    choice = prompt("Test type", default="1", choices=["1", "2", "3", "0"])
    if choice == "0":
        return

    # ---- 1. Unit tests via meson test -------------------------------------
    if choice == "1":
        if not build_dir or not os.path.exists(os.path.join(build_dir, "build.ninja")):
            err("No build directory found.  Build first with option 12.")
            return
        info(f"Running: meson test -C {build_dir}")
        meson = shutil.which("meson")
        if not meson:
            err("meson not found.")
            return
        r = subprocess.run([meson, "test", "-C", build_dir, "--print-errorlogs"])
        if r.returncode == 0:
            ok("All unit tests passed.")
        else:
            warn("Some tests failed — check the output above.")
        return

    # ---- 2. Smoke test ----------------------------------------------------
    if choice == "2":
        if not src_root:
            err("Source root not found.")
            return
        smoke = os.path.join(src_root, "tools", "smoketest.sh")
        if not os.path.isfile(smoke):
            err(f"smoketest.sh not found at: {smoke}")
            return
        tarball = prompt(
            "Path to source tarball (ophion-x.y.tar.gz)",
            default="",
        )
        if not tarball or not os.path.isfile(tarball):
            err(f"Tarball not found: {tarball}")
            return
        info(f"Running: sh {smoke} {tarball}")
        r = subprocess.run(["sh", smoke, tarball])
        if r.returncode == 0:
            ok("Smoke test PASSED.")
        else:
            warn("Smoke test FAILED — see output above.")
        return

    # ---- 3. Stress test ---------------------------------------------------
    if choice == "3":
        if not src_root:
            err("Source root not found.")
            return
        stress = os.path.join(src_root, "tests", "test_stress.py")
        if not os.path.isfile(stress):
            err(f"test_stress.py not found at: {stress}")
            return

        info("The stress test requires a running Ophion server on 127.0.0.1:16667")
        info("with an oper account: testoper / testpass123")
        info("")
        warn("The test sends thousands of IRC messages and will trigger flood limits.")
        warn("Do NOT run against a production server with real users.")
        print()

        if not prompt_yn("Continue with stress test?", default="no"):
            return

        python3 = shutil.which("python3") or shutil.which("python")
        if not python3:
            err("python3 not found.")
            return
        info(f"Running: {python3} {stress}")
        print()
        r = subprocess.run([python3, stress], cwd=src_root)
        if r.returncode == 0:
            ok("Stress test PASSED — all checks passed.")
        else:
            warn("Stress test FAILED — see output above.")
        return



def menu_rebuild():
    """
    Quick rebuild using the existing meson build directory.

    Steps:
      1. Locate the source tree and verify build/ exists.
      2. Optionally run 'git pull' to fetch the latest changes.
      3. Run ninja to recompile (incremental — only changed files).
      4. Run meson install (with sudo/doas if the prefix needs root).
    """
    section("Rebuild Ophion")

    src_root = _detect_source_root()
    if not src_root:
        err("Ophion source tree not found.")
        err("Run this script from inside the source directory.")
        return

    build_dir = os.path.join(src_root, "build")
    if not os.path.exists(os.path.join(build_dir, "build.ninja")):
        err(f"No existing build found at: {build_dir}")
        err("Use option 12 (Build & Install) to do a full build first.")
        return

    prefix = _read_build_prefix(build_dir)
    ok(f"Source root : {src_root}")
    ok(f"Build dir   : {build_dir}")
    if prefix:
        ok(f"Install prefix: {prefix}")
    print()

    # ---- Optional git pull -------------------------------------------------
    git = shutil.which("git")
    if git and os.path.isdir(os.path.join(src_root, ".git")):
        if prompt_yn("Run 'git pull' first to fetch latest changes?", default="yes"):
            info("Pulling latest changes…")
            r = subprocess.run([git, "pull"], cwd=src_root)
            if r.returncode != 0:
                warn("git pull reported errors — continuing with rebuild.")
            else:
                ok("git pull complete.")
            print()

    # ---- ninja build -------------------------------------------------------
    ninja = shutil.which("ninja") or shutil.which("ninja-build")
    if not ninja:
        err("ninja not found — cannot build.")
        return

    jobs = str(max(1, (os.cpu_count() or 2)))
    info(f"Compiling ({jobs} parallel jobs)…")
    r = subprocess.run([ninja, "-C", build_dir, "-j", jobs])
    if r.returncode != 0:
        err("Build failed.  Check the output above.")
        return
    ok("Build successful!")
    print()

    # ---- meson install -----------------------------------------------------
    meson = shutil.which("meson")
    if not meson:
        warn("meson not found — cannot install.")
        ok(f"Rebuild complete.  Install manually:  ninja -C {build_dir} install")
        return

    prefix_str = f" to {prefix}" if prefix else ""
    if not prompt_yn(f"Install{prefix_str} now?", default="yes"):
        ok(f"Rebuild complete.  Install manually:  meson install -C {build_dir}")
        return

    _, _, _, sudo_cmd = _detect_platform()
    needs_root = bool(prefix) and not prefix.startswith(os.path.expanduser("~"))

    if needs_root and os.geteuid() != 0:
        if not sudo_cmd:
            warn(f"Need root to install to {prefix} but no sudo/doas found.")
            warn(f"Install manually:  sudo meson install -C {build_dir}")
            return
        r = _run_elevated([meson, "install", "-C", build_dir], sudo_cmd)
    else:
        r = subprocess.run([meson, "install", "-C", build_dir])

    if r is None or r.returncode != 0:
        err("Install failed.  Check the output above.")
        return

    ok("Ophion rebuilt and installed successfully.")
    if prefix:
        ok(f"  Binary : {prefix}/bin/ophion")
    print()
    info("To apply the update, restart the server:")
    if prefix:
        info(f"  {prefix}/bin/ophion -configfile {prefix}/etc/ircd.conf")


# ---------------------------------------------------------------------------
# Nuke-and-rebuild (clean slate)
# ---------------------------------------------------------------------------

def menu_nuke_rebuild(build_type=None):
    """
    Wipe the build tree and installed binaries/modules/logs, then do a full
    clean meson setup + compile + install.

    Always preserved:
      • etc/ircd.conf and etc/*.conf   — server configuration

    Deleted from the source tree:
      • build/                         — entire meson build directory

    Deleted from the install prefix:
      • bin/                           — server binary and tools
      • lib/ / modules/ / autoload/    — compiled .so modules
      • logs/                          — log files
      • include/                       — installed headers (if any)

    Optionally deleted (second confirmation prompt):
      • *.db / *.sqlite / *.sqlite3    — all persistent data (services,
                                         bans, GAG list, channel registrations)
    """
    section("Nuke & Clean Rebuild")

    src_root = _detect_source_root()
    if not src_root:
        err("Ophion source tree not found.")
        err("Run this script from inside the source directory.")
        return

    build_dir = os.path.join(src_root, "build")

    # Determine the install prefix — prefer what is recorded in the existing
    # build dir so the user does not have to re-enter it.
    prefix = _read_build_prefix(build_dir) if os.path.exists(build_dir) else None
    if not prefix:
        install_root = _detect_install_root()
        if install_root:
            prefix = install_root
    if not prefix:
        info("Could not auto-detect the install prefix.")
        prefix = prompt("Install prefix", default=os.path.expanduser("~/ircd"))

    ok(f"Source root    : {src_root}")
    ok(f"Build dir      : {build_dir}")
    ok(f"Install prefix : {prefix}")
    print()
    warn("This will DELETE the build directory and all installed binaries/")
    warn("modules/logs under the prefix.  ircd.conf is always preserved.")
    warn("You will be asked separately whether to also purge databases.")
    print()

    if not prompt_yn("Proceed with nuke and full rebuild?", default="no"):
        info("Aborted.")
        return

    # ---- Optional database purge -------------------------------------------
    print()
    warn("DATABASE PURGE OPTION")
    warn("Purging databases will permanently delete ALL of the following:")
    warn("  • services.db  — registered nicks, channels, and accounts")
    warn("  • ban.db       — persistent K-lines, G-lines, and GAG entries")
    warn("  • Any other *.db / *.sqlite files under the install prefix")
    warn("This cannot be undone.  The server will start as a clean slate.")
    print()
    purge_dbs = prompt_yn(
        "Also purge ALL databases for a completely clean slate?",
        default="no",
    )

    # ---- Wipe the meson build directory ------------------------------------
    if os.path.exists(build_dir):
        info(f"Removing {build_dir} …")
        try:
            shutil.rmtree(build_dir)
            ok("Build directory removed.")
        except Exception as e:
            err(f"Failed to remove build dir: {e}")
            return
    else:
        info("No build directory found — skipping.")

    # ---- Wipe installed files (binaries, modules, logs) -------------------
    # Subdirectories to nuke unconditionally.
    nuke_dirs = ["bin", "lib", "modules", "logs", "include"]
    # Within etc/ we only remove non-config files (the .conf stays).
    # We never touch data files (*.db, *.sqlite).
    if os.path.isdir(prefix):
        for subdir in nuke_dirs:
            target = os.path.join(prefix, subdir)
            if os.path.isdir(target):
                info(f"Removing {target} …")
                try:
                    shutil.rmtree(target)
                    ok(f"  {subdir}/ removed.")
                except Exception as e:
                    warn(f"  Could not remove {target}: {e}")
        # Truncate log files individually if they survived (e.g. open handles)
        logs_dir = os.path.join(prefix, "logs")
        if os.path.isdir(logs_dir):
            for fname in os.listdir(logs_dir):
                if fname.endswith(".log"):
                    try:
                        open(os.path.join(logs_dir, fname), "w").close()
                    except Exception:
                        pass

        # ---- Database purge (opt-in) ----------------------------------------
        if purge_dbs:
            db_extensions = (".db", ".sqlite", ".sqlite3")
            # Search the whole prefix for database files
            db_files_found = []
            for dirpath, _dirnames, filenames in os.walk(prefix):
                for fname in filenames:
                    if fname.lower().endswith(db_extensions):
                        db_files_found.append(os.path.join(dirpath, fname))

            if db_files_found:
                info("Purging databases:")
                for db_path in db_files_found:
                    try:
                        os.remove(db_path)
                        ok(f"  Deleted: {db_path}")
                    except Exception as e:
                        warn(f"  Could not delete {db_path}: {e}")
                ok("All databases purged.")
            else:
                info("No database files found under the prefix — nothing to purge.")
    else:
        info(f"Prefix {prefix} does not exist yet — nothing to wipe.")

    print()

    # ---- Full meson setup --------------------------------------------------
    meson = shutil.which("meson")
    if not meson:
        err("meson not found — cannot configure.")
        return

    # ---- Build type --------------------------------------------------------
    if build_type is None:
        build_type = _prompt_build_type(default="release")
    ok(f"Build type: {build_type}")
    print()

    info("Running meson setup …")
    meson_cmd = [meson, "setup", build_dir, f"--prefix={prefix}", f"--buildtype={build_type}"]
    info("  " + " ".join(meson_cmd))
    r = subprocess.run(meson_cmd, cwd=src_root)
    if r.returncode != 0:
        err("Meson setup failed.  Fix the errors above and try again.")
        return
    ok("Meson configuration complete.")

    # ---- Check what meson actually detected --------------------------------
    _build_warn_missing_features(build_dir)

    # ---- ninja build -------------------------------------------------------
    ninja = shutil.which("ninja") or shutil.which("ninja-build")
    if not ninja:
        err("ninja not found — cannot build.")
        return

    jobs = str(max(1, (os.cpu_count() or 2)))
    info(f"Compiling ({jobs} parallel jobs) …")
    r = subprocess.run([ninja, "-C", build_dir, "-j", jobs])
    if r.returncode != 0:
        err("Build failed.  Check the output above.")
        return
    ok("Build successful!")
    print()

    # ---- meson install -----------------------------------------------------
    _, _, _, sudo_cmd = _detect_platform()
    needs_root = not prefix.startswith(os.path.expanduser("~"))

    info(f"Installing to {prefix} …")
    if needs_root and os.geteuid() != 0:
        if not sudo_cmd:
            warn(f"Need root to install to {prefix} but no sudo/doas found.")
            warn(f"Install manually:  sudo meson install -C {build_dir}")
            return
        r = _run_elevated([meson, "install", "-C", build_dir], sudo_cmd)
    else:
        r = subprocess.run([meson, "install", "-C", build_dir])

    if r is None or r.returncode != 0:
        err("Install failed.  Check the output above.")
        return

    ok("Ophion rebuilt and installed from scratch.")
    ok(f"  Binary  : {prefix}/bin/ophion")
    ok(f"  Modules : {prefix}/modules/")
    print()

    # ---- Copy all Python modules from source tree --------------------------
    # meson install_data only covers modules explicitly listed in
    # python_modules/meson.build.  Ensure the full set of .py files is
    # deployed — including m_news.py and m_example.py — and create the
    # destination directory if meson did not (e.g. when HAVE_PYTHON is off).
    py_src = os.path.join(src_root, "python_modules")
    py_dst = os.path.join(prefix, "modules", "python")
    etc_dir = os.path.join(prefix, "etc")
    if os.path.isdir(py_src):
        try:
            os.makedirs(py_dst, exist_ok=True)
        except Exception as e:
            warn(f"Could not create {py_dst}: {e}")
        copied = []
        for fname in sorted(os.listdir(py_src)):
            if not fname.endswith(".py"):
                continue
            src_file = os.path.join(py_src, fname)
            dst_file = os.path.join(py_dst, fname)
            try:
                shutil.copy2(src_file, dst_file)
                copied.append(fname)
            except Exception as e:
                warn(f"Could not copy {fname}: {e}")
        if copied:
            ok(f"Python modules deployed to {py_dst}: {', '.join(copied)}")
        else:
            warn(f"No .py files found in {py_src} to deploy.")

        # Write a default etc/news.conf if one doesn't already exist, so the
        # operator has a ready-to-edit config file from the first boot.
        # Never overwrite an existing file — preserve operator customisations.
        news_conf = os.path.join(etc_dir, "news.conf")
        if not os.path.isfile(news_conf):
            try:
                os.makedirs(etc_dir, exist_ok=True)
                with open(news_conf, "w", encoding="utf-8") as fh:
                    json.dump(_MNEWS_DEFAULTS, fh, indent=2)
                    fh.write("\n")
                ok(f"Default news.conf written to {news_conf}")
                info("Edit it with:  setup.py → News Bot menu, or open it directly.")
            except Exception as e:
                warn(f"Could not write news.conf to etc/: {e}")

        # Remove the stale etc/m_news.py that older setup.py versions incorrectly
        # placed there.  It is not a loadable module from etc/ and serves no purpose.
        stale_py = os.path.join(etc_dir, "m_news.py")
        if os.path.isfile(stale_py):
            try:
                os.remove(stale_py)
                ok(f"Removed stale etc/m_news.py (replaced by news.conf).")
            except Exception as e:
                warn(f"Could not remove stale etc/m_news.py: {e}")
    print()

    # Regenerate dhparams.pem using the freshly built ophion-mkdhparam so the file
    # is always in sync with the binary that produced it.
    _gen_dh(os.path.join(prefix, "etc", "tls"), force=True)
    print()

    info("To start the server:")
    info(f"  {prefix}/bin/ophion -configfile {prefix}/etc/ircd.conf")


# ---------------------------------------------------------------------------
# Python Modules menu
# ---------------------------------------------------------------------------

# Known pip dependencies for Python modules.
# Each entry: module_basename → list of (import_name, pip_package, required, description)
#   required=True  → module cannot run without this package
#   required=False → optional; a stdlib fallback exists
_PYMOD_DEPS: dict = {
    "m_news.py": [
        ("feedparser", "feedparser", False,
         "faster/more reliable RSS parsing (stdlib XML fallback available)"),
    ],
    "discordd.py": [
        ("websockets",  "websockets>=12.0", True,  "Discord WebSocket gateway"),
        ("aiohttp",     "aiohttp>=3.9",     True,  "Discord REST API / HTTP client"),
    ],
}


def _check_and_offer_pip_deps(module_name: str) -> None:
    """Check Python dependencies for *module_name* and offer pip install."""
    import importlib.util as _ilu
    dep_list = _PYMOD_DEPS.get(module_name)
    if not dep_list:
        return

    missing_req  = []   # (import_name, pip_pkg, desc)
    missing_opt  = []

    for import_name, pip_pkg, required, desc in dep_list:
        spec = _ilu.find_spec(import_name.split(".")[0])
        if spec is None:
            (missing_req if required else missing_opt).append(
                (import_name, pip_pkg, desc)
            )

    if not missing_req and not missing_opt:
        return

    print()
    if missing_req:
        warn(f"Required dependencies for {module_name} are not installed:")
        for _, pkg, desc in missing_req:
            info(f"  {pkg}  — {desc}")
    if missing_opt:
        info(f"Optional dependencies for {module_name} (stdlib fallback available):")
        for _, pkg, desc in missing_opt:
            info(f"  {pkg}  — {desc}")
    print()

    to_install = []
    if missing_req:
        if prompt_yn(f"Install required packages via pip3?", default="yes"):
            to_install.extend(pkg for _, pkg, _ in missing_req)
    if missing_opt:
        if prompt_yn(f"Install optional packages via pip3?", default="yes"):
            to_install.extend(pkg for _, pkg, _ in missing_opt)

    for pkg in to_install:
        rc = os.system(f"pip3 install '{pkg}'")
        if rc == 0:
            ok(f"  {pkg} installed.")
        else:
            warn(f"  pip3 install '{pkg}' failed (exit code {rc}). Install manually.")


def _detect_available_python_modules():
    """
    Return a list of (basename, description) for Python modules that can be
    loaded via loadmodule in ircd.conf.

    Detection order:
      1. python_modules/ in the source tree (e.g. m_example.py)
      2. <install_root>/modules/ — installed .py modules
    Deduplicates by basename so source-tree entries take precedence.
    """
    found = {}   # basename → description

    # Brief descriptions for well-known modules
    _KNOWN = {
        "m_example.py":  "example Python module (demonstrates the API)",
        "m_news.py":     "in-process news bot (RSS/Atom headlines, pseudo-client, no daemon)",
        "discordd.py":   "Discord gateway bridge (relay IRC ↔ Discord, external daemon)",
    }

    def _scan_dir(path):
        try:
            for entry in sorted(os.scandir(path), key=lambda e: e.name):
                if entry.is_file() and entry.name.endswith(".py") and not entry.name.startswith("_"):
                    name = entry.name
                    if name not in found:
                        found[name] = _KNOWN.get(name, "")
        except (PermissionError, FileNotFoundError):
            pass

    src_root = _detect_source_root()
    if src_root:
        _scan_dir(os.path.join(src_root, "python_modules"))
        # Also expose the standalone daemons — they can be referenced by path
        for subdir in ("discordd",):
            d = os.path.join(src_root, subdir)
            _scan_dir(d)

    install_root = _detect_install_root()
    if install_root:
        _scan_dir(os.path.join(install_root, "modules"))

    return list(found.items())   # [(basename, description), …]


def menu_python_modules(conf):
    """Manage Python (.py) modules loaded in ircd.conf."""
    section("Python Modules")
    info("Python .py modules extend Ophion with IRC commands and hooks written in")
    info("Python 3.  Each module is loaded with a loadmodule directive, e.g.:")
    info("  loadmodule \"m_example.py\";")
    info("Modules can also be loaded at runtime with /MODLOAD m_example.py")
    info("and removed with /MODUNLOAD m_example.py")
    print()

    while True:
        loaded = conf.list_python_modules()
        if loaded:
            info(f"Currently configured Python modules ({len(loaded)}):")
            for m in loaded:
                print(f"    {m}")
        else:
            info("No Python modules currently configured.")
        print()
        print("  1) Add a Python module")
        print("  2) Remove a Python module")
        print("  0) Back")
        print()
        choice = prompt("Choice", default="0", choices=["0", "1", "2"])
        if choice == "0":
            break
        elif choice == "1":
            available = _detect_available_python_modules()
            already   = set(conf.list_python_modules())
            # Filter to modules not yet loaded (show all, mark loaded ones)
            if available:
                print()
                info("Available Python modules (detected in source/install tree):")
                for i, (bname, desc) in enumerate(available, 1):
                    tag = " [loaded]" if bname in already else ""
                    desc_str = f" — {desc}" if desc else ""
                    print(f"    {i}) {bname}{desc_str}{tag}")
                print(f"    {len(available)+1}) Enter custom filename")
                print()
                pick = prompt(
                    f"Select module (1-{len(available)+1}, 0 to cancel)",
                    default="0"
                ).strip()
                if pick == "0":
                    continue
                try:
                    idx = int(pick) - 1
                    if idx == len(available):
                        name = prompt("Module filename (e.g. m_example.py)").strip()
                    elif 0 <= idx < len(available):
                        name = available[idx][0]
                    else:
                        warn("Invalid selection.")
                        continue
                except ValueError:
                    warn("Invalid input.")
                    continue
            else:
                name = prompt("Module filename (e.g. m_example.py)").strip()
            if not name:
                continue
            if not name.endswith(".py"):
                name += ".py"
            conf.ensure_loadmodule(name)
            ok(f"{name} added to config")
            _check_and_offer_pip_deps(os.path.basename(name))
        elif choice == "2":
            loaded = conf.list_python_modules()
            if not loaded:
                warn("No Python modules configured.")
                continue
            info("Select module to remove:")
            for i, m in enumerate(loaded, 1):
                print(f"    {i}) {m}")
            pick = prompt("Number to remove (0 to cancel)", default="0")
            if pick == "0":
                continue
            try:
                idx = int(pick) - 1
                if 0 <= idx < len(loaded):
                    conf.remove_loadmodule(loaded[idx])
                    ok(f"{loaded[idx]} removed from config")
                else:
                    warn("Invalid selection.")
            except ValueError:
                warn("Invalid input.")


# ---------------------------------------------------------------------------
# Top-level management menu (existing config)
# ---------------------------------------------------------------------------

def menu_main(conf):
    from_install = bool(_detect_install_root())
    while True:
        section(f"Ophion IRC — Configuration Manager  v{VERSION}")

        # ── Status summary ───────────────────────────────────────────────
        ops     = conf.list_operators()
        servers = conf.list_servers()
        py_mods = conf.list_python_modules()

        # TLS status
        si_block = conf._get_block("serverinfo") or ""
        tls_ok = bool(re.search(r'ssl_cert\s*=', si_block, re.IGNORECASE))
        tls_tag = _green("TLS ✔") if tls_ok else _yellow("TLS —")

        # Server name
        m_sname = re.search(r'name\s*=\s*"([^"]+)"', si_block, re.IGNORECASE)
        srv_name = m_sname.group(1) if m_sname else _dim("(not set)")

        print(f"  {_bold('Config')}   : {conf.path}")
        print(f"  {_bold('Server')}   : {srv_name}   {tls_tag}")
        print(f"  {_bold('Operators')}: "
              + (_cyan(str(len(ops))) + f"  ({', '.join(ops)})" if ops
                 else _dim("none")))
        print(f"  {_bold('S2S links')}: "
              + (_cyan(str(len(servers))) + f"  ({', '.join(servers)})" if servers
                 else _dim("none")))
        if py_mods:
            print(f"  {_bold('Py mods')}  : {', '.join(os.path.basename(m) for m in py_mods)}")

        # Discord status
        discord_cfg = conf.get_discord()
        if discord_cfg:
            d_en = discord_cfg.get("enabled") == "yes"
            discord_tag = _green(" ✔ enabled") if d_en else _dim(" disabled")
        else:
            discord_tag = ""

        # GeoIP status
        geoip_cfg  = conf.get_geoip()
        geoip_auto = {f: _geoip_find_default(f) for f in ('country_db', 'asn_db', 'city_db')}
        if geoip_cfg:
            n = sum(1 for f in ('country_db', 'asn_db', 'city_db') if geoip_cfg.get(f))
            geoip_tag = _green(f" {n} db(s)")
        elif any(geoip_auto.values()):
            n = sum(1 for v in geoip_auto.values() if v)
            geoip_tag = _cyan(f" {n} auto-detected")
        else:
            geoip_tag = _dim(" no databases")

        # Spam filter
        sf_rules = conf.list_spamfilter_rules()
        sf_tag   = _cyan(f" {len(sf_rules)} rule(s)") if sf_rules else _dim(" none")

        # DNSBL / iplist
        dnsbl_count  = len(conf.list_dnsbl_blocks())
        iplist_count = len(conf.list_iplist_blocks())
        if dnsbl_count or iplist_count:
            cf_tag = _cyan(f" {dnsbl_count} DNSBL")
            if iplist_count:
                cf_tag += _cyan(f", {iplist_count} iplist")
        else:
            cf_tag = _dim(" none")

        # m_news.py
        mnews_tag = (_green(" loaded") if "m_news.py" in py_mods
                     else _dim(" not loaded"))

        # ── Menu ─────────────────────────────────────────────────────────
        print()
        print(_bold(_cyan("  ┌─ Core Configuration ──────────────────────────────────────────┐")))
        print("   1)  Server info          name, SID, description, network, nicklen")
        print("   2)  Listen ports         add/remove/edit, TLS, PROXY v2, SNI, WebSocket")
        print("   3)  Flood & general limits")
        print("   4)  Operators / admins   password, certfp, privsets")
        print("   5)  Server links         connect{} blocks, certfp, transport modules")
        print("   6)  SSL / TLS            self-signed or Let's Encrypt; DH params")
        print("   7)  Services             nick/channel registration, memos, vhosts")
        print("   8)  Channel limits       max_bans, PROP depth, ACCESS, exceptions")
        print("   9)  IRCX modules         channel modes, commands, property system")
        print("  10)  Python modules       load/unload .py extension modules")
        print(_bold(_cyan("  └───────────────────────────────────────────────────────────────┘")))
        print()
        print(_bold(_green("  ┌─ Security & Network ──────────────────────────────────────────┐")))
        print("  24)  Admin contact       name, title, email shown in /ADMIN")
        print("  25)  Security & privacy  certfp, nick-flood, throttle, reject cache, WHOIS")
        print("  26)  Server hiding       /LINKS topology privacy (flatten_links, hidden)")
        print("  27)  STS                 IRCv3 Strict Transport Security — always-TLS")
        print(_bold(_green("  └───────────────────────────────────────────────────────────────┘")))
        print()
        print(_bold(_magenta("  ┌─ Extensions & Integrations ───────────────────────────────────┐")))
        print(f"  11)  Discord bridge      IRC ↔ Discord relay{discord_tag}")
        print(f"  12)  Spam filter         scored glob/regex rules, REHASH-safe{sf_tag}")
        print(f"  13)  Connection filter   DNSBL zones + IP/CIDR blocklists{cf_tag}")
        print(f"  14)  GeoIP               country/city/ASN WHOIS, PROP, extbans{geoip_tag}")
        print(f"  15)  News bot            m_news.py — 19 RSS sources, !news cmd{mnews_tag}")
        print("  16)  Keep-alive crontab  auto-restart if server process stops")
        print("  17)  Run tests           unit / smoke / stress test suite")
        print("  18)  Other setups        load balancer / PROXY v2, miscellaneous")
        print(_bold(_magenta("  └───────────────────────────────────────────────────────────────┘")))

        # Build section (source-tree only)
        src_root  = None
        has_build = False
        if not from_install:
            src_root  = _detect_source_root()
            has_build = bool(src_root and os.path.exists(
                os.path.join(src_root, "build", "build.ninja")))
            print()
            print(_bold(_blue("  ┌─ Build & Install ─────────────────────────────────────────────┐")))
            print("  19)  Build & install     detect deps, compile, install to prefix")
            if has_build:
                print("  20)  Rebuild             incremental recompile after git pull")
            print(_bold(_blue("  └───────────────────────────────────────────────────────────────┘")))

        print()
        print(_bold(_dim("  ┌─ File & Maintenance ──────────────────────────────────────────┐")))
        print("  21)  Check & repair config  13-point syntax check + auto-fix")
        print("  22)  Repair paths           fix stale paths after prefix change")
        print("  23)  Save & exit")
        print("   0)  Exit without saving")
        print(_bold(_dim("  └───────────────────────────────────────────────────────────────┘")))
        print()

        valid = ["0","1","2","3","4","5","6","7","8","9",
                 "10","11","12","13","14","15","16","17","18",
                 "21","22","23","24","25","26","27"]
        if not from_install:
            valid.append("19")
            if has_build:
                valid.append("20")
        choice = prompt("Choice", default="23", choices=valid)
        if choice == "0":
            if prompt_yn("Exit WITHOUT saving?", default="no"):
                sys.exit(0)
        elif choice == "1":  menu_serverinfo(conf, "advanced")
        elif choice == "2":  menu_edit_listeners(conf)
        elif choice == "3":  menu_general(conf, "advanced")
        elif choice == "4":  menu_operators(conf)
        elif choice == "5":  menu_servers(conf)
        elif choice == "6":  menu_tls(conf, "advanced")
        elif choice == "7":  menu_services(conf, "advanced")
        elif choice == "8":  menu_channel_prop(conf, "advanced")
        elif choice == "9":  menu_ircx_modules(conf)
        elif choice == "10": menu_python_modules(conf)
        elif choice == "11": menu_discord(conf)
        elif choice == "12": menu_spamfilters(conf)
        elif choice == "13": menu_dnsbl_iplist(conf)
        elif choice == "14": menu_geoip(conf)
        elif choice == "15": menu_newsd(conf)
        elif choice == "16": menu_keepalive(conf)
        elif choice == "17": menu_run_tests(conf)
        elif choice == "18": menu_other_setups(conf)
        elif choice == "24": menu_admin(conf, "advanced")
        elif choice == "25": menu_security(conf, "advanced")
        elif choice == "26": menu_serverhide(conf, "advanced")
        elif choice == "27": menu_sts(conf, "advanced")
        elif choice == "21": menu_check_config(conf)
        elif choice == "22": menu_repair_paths(conf)
        elif choice == "23":
            print()
            info(f"Current save path: {conf.path}")
            if prompt_yn("Save to a different location?", default="no"):
                print()
                print("  1) Home directory  ~/ircd")
                print("  2) System-wide     /usr/local")
                print("  3) Custom prefix")
                pchoice = prompt("Install location", default="1",
                                 choices=["1", "2", "3"])
                if pchoice == "1":
                    new_prefix = os.path.expanduser("~/ircd")
                elif pchoice == "2":
                    new_prefix = "/usr/local"
                else:
                    new_prefix = prompt("Prefix path", default="/opt/ophion")
                conf.path = os.path.join(new_prefix, "etc", "ircd.conf")
                ok(f"Saving to: {conf.path}")
            conf.save()
            break
        elif choice == "19" and not from_install: menu_build_install()
        elif choice == "20" and not from_install: menu_rebuild()


# ---------------------------------------------------------------------------
# Repair paths
# ---------------------------------------------------------------------------

def menu_check_config(conf):
    """
    Comprehensive config check and auto-repair:
      1. Binary -conftest (ircd syntax check)
      2. Unquoted string values
      3. Required top-level blocks (serverinfo, admin, general, listen, auth)
      4. serverinfo required fields (name, sid, description, network_name)
      5. Duplicate server names
      6. Operator block completeness (name, user, password, privset)
      7. DNSBL block validation (host present, valid action, enabled flag)
      8. iplist block validation (url present, valid action)
      9. DoT: dns_server must be set when secure_dns = yes
     10. TLS: cert/key files exist on disk
     11. Listen port uniqueness
     12. Missing semicolons on bare key=value lines
     13. Deprecated blacklist{} blocks
    """
    import subprocess

    section("Check & Repair Configuration")

    # ---- 1. Binary config-check ----------------------------------------
    prefix = os.path.dirname(os.path.dirname(os.path.abspath(conf.path)))
    ircd   = os.path.join(prefix, "bin", "ophion")
    if not os.path.isfile(ircd):
        ircd = shutil.which("ophion") or ""

    if ircd:
        info(f"Running: {ircd} -configfile {conf.path} -conftest")
        result = subprocess.run(
            [ircd, "-configfile", conf.path, "-conftest"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=15,
        )
        output = result.stdout.decode("utf-8", errors="replace").strip()
        if output:
            for line in output.splitlines():
                print(f"  {line}")
        if result.returncode == 0:
            ok("Binary config-check passed — no syntax errors reported.")
        else:
            warn("Binary config-check reported errors (see above).")
        print()
    else:
        warn("ophion binary not found in install prefix; skipping binary check.")
        print()

    changed = False

    # ---- 2. Unquoted string values -------------------------------------
    subsection("Unquoted string values")
    QUOTED_STRING_KEYS = [
        "cloaking_style", "default_umodes", "cloaking_secret",
        "network_name", "default_invisible_umodes",
        "default_cidr_ipv4_bitlen", "default_cidr_ipv6_bitlen",
        "dns_server", "network_desc", "server_name",
    ]
    fixed_any = False
    for key in QUOTED_STRING_KEYS:
        pat = re.compile(
            rf'(\b{re.escape(key)}\s*=\s*)([^";][^;]*?)(;)',
            re.MULTILINE,
        )
        m = pat.search(conf.text)
        if not m:
            continue
        raw = m.group(2).strip()
        if raw.startswith('"') and raw.endswith('"'):
            continue
        quoted = f'"{raw}"'
        info(f"  {key}: unquoted {raw!r}  →  {quoted}")
        conf.text = conf.text[:m.start(2)] + quoted + conf.text[m.end(2):]
        ok(f"  {key}: fixed")
        changed = True
        fixed_any = True
    if not fixed_any:
        ok("No unquoted-string issues found.")

    # ---- 3. Required top-level blocks ----------------------------------
    subsection("Required top-level blocks")
    REQUIRED_BLOCKS = ["serverinfo", "admin", "general", "listen", "auth"]
    for blk in REQUIRED_BLOCKS:
        if re.search(rf'\b{blk}\s*\{{', conf.text, re.IGNORECASE):
            ok(f"  {blk}{{}}  present")
        else:
            warn(f"  {blk}{{}}  MISSING — add a {blk}{{}} block")

    # ---- 4. serverinfo required fields ---------------------------------
    subsection("serverinfo{} required fields")
    si_block = conf._get_block("serverinfo")
    if si_block:
        for field in ("name", "sid", "description", "network_name"):
            if re.search(rf'\b{field}\s*=', si_block, re.IGNORECASE):
                ok(f"  serverinfo::{field}  present")
            else:
                warn(f"  serverinfo::{field}  MISSING")
    else:
        warn("  serverinfo{} block not found — skipping field checks")

    # ---- 5. Duplicate server names in connect{} blocks ----------------
    subsection("Duplicate connect{} server names")
    connect_names = re.findall(
        r'connect\s*"([^"]+)"\s*\{', conf.text, re.IGNORECASE)
    seen = set()
    dup_found = False
    for n in connect_names:
        if n in seen:
            warn(f"  Duplicate connect block: \"{n}\"")
            dup_found = True
        seen.add(n)
    if not dup_found:
        ok(f"  {len(connect_names)} connect block(s) — no duplicates")

    # ---- 6. Operator block completeness --------------------------------
    subsection("Operator block completeness")
    oper_issues = 0
    for m in re.finditer(r'operator\s*"([^"]+)"\s*\{([^}]*)\}',
                         conf.text, re.IGNORECASE | re.DOTALL):
        name, body = m.group(1), m.group(2)
        certfp_only = bool(re.search(r'\bflags\s*=\s*certfp_only\b', body, re.IGNORECASE))
        for field in ("user", "password", "privset"):
            if field == "password" and certfp_only:
                continue   # certfp_only operators authenticate by fingerprint alone
            if not re.search(rf'\b{field}\s*=', body, re.IGNORECASE):
                warn(f"  operator \"{name}\" missing field: {field}")
                oper_issues += 1
    if oper_issues == 0:
        ok("  All operator blocks have required fields")

    # ---- 7. DNSBL block validation ------------------------------------
    subsection("dnsbl{} block validation")
    dnsbl_issues = 0
    VALID_ACTIONS = {"reject", "warn", "kline"}
    for m in re.finditer(r'(?:dnsbl|blacklist)\s*\{([^}]*)\}',
                         conf.text, re.IGNORECASE | re.DOTALL):
        body = m.group(1)
        hm = re.search(r'host\s*=\s*"([^"]+)"', body, re.IGNORECASE)
        host = hm.group(1) if hm else "(no host)"
        if not hm:
            warn(f"  dnsbl block missing required 'host' directive")
            dnsbl_issues += 1
        if not re.search(r'reject_reason\s*=', body, re.IGNORECASE):
            warn(f"  dnsbl \"{host}\" missing required 'reject_reason'")
            dnsbl_issues += 1
        am = re.search(r'action\s*=\s*(\w+)', body, re.IGNORECASE)
        if am and am.group(1).lower() not in VALID_ACTIONS:
            warn(f"  dnsbl \"{host}\" invalid action '{am.group(1)}' (reject|warn|kline)")
            dnsbl_issues += 1
    if dnsbl_issues == 0:
        dnsbl_count = len(re.findall(r'(?:dnsbl|blacklist)\s*\{', conf.text, re.IGNORECASE))
        ok(f"  {dnsbl_count} dnsbl block(s) — no issues found")
    # Deprecated blacklist{} check
    bl_count = len(re.findall(r'\bblacklist\s*\{', conf.text, re.IGNORECASE))
    if bl_count:
        warn(f"  {bl_count} deprecated blacklist{{}} block(s) found — rename to dnsbl{{}}")

    # ---- 8. iplist block validation -----------------------------------
    subsection("iplist{} block validation")
    iplist_issues = 0
    for m in re.finditer(r'iplist\s*\{([^}]*)\}',
                         conf.text, re.IGNORECASE | re.DOTALL):
        body = m.group(1)
        um = re.search(r'url\s*=\s*"([^"]+)"', body, re.IGNORECASE)
        url = um.group(1) if um else "(no url)"
        if not um:
            warn("  iplist block missing required 'url' directive")
            iplist_issues += 1
        if not re.search(r'reject_reason\s*=', body, re.IGNORECASE):
            warn(f"  iplist \"{url}\" missing required 'reject_reason'")
            iplist_issues += 1
        am = re.search(r'action\s*=\s*(\w+)', body, re.IGNORECASE)
        if am and am.group(1).lower() not in VALID_ACTIONS:
            warn(f"  iplist \"{url}\" invalid action '{am.group(1)}'")
            iplist_issues += 1
    if iplist_issues == 0:
        il_count = len(re.findall(r'\biplist\s*\{', conf.text, re.IGNORECASE))
        ok(f"  {il_count} iplist block(s) — no issues found")

    # ---- 9. DoT consistency check -------------------------------------
    subsection("DNS over TLS (secure_dns) consistency")
    sdm = re.search(r'\bsecure_dns\s*=\s*(yes|no)\b', conf.text, re.IGNORECASE)
    if sdm and sdm.group(1).lower() == "yes":
        dsm = re.search(r'\bdns_server\s*=\s*"([^"]+)"', conf.text, re.IGNORECASE)
        if dsm:
            ok(f"  secure_dns = yes, dns_server = \"{dsm.group(1)}\"")
        else:
            warn("  secure_dns = yes but dns_server not set — will default to 1.1.1.1")
    else:
        ok("  secure_dns = no (plain UDP DNS)")

    # ---- 10. TLS certificate / key file existence ---------------------
    subsection("TLS certificate and key file paths")
    tls_issues = 0
    for field in ("tls_cert", "tls_key", "ssl_cert", "ssl_private_key"):
        for m in re.finditer(rf'\b{field}\s*=\s*"([^"]+)"', conf.text, re.IGNORECASE):
            path = m.group(1)
            if os.path.exists(path):
                ok(f"  {field}: {path}  (exists)")
            else:
                warn(f"  {field}: {path}  FILE NOT FOUND")
                tls_issues += 1
    if tls_issues == 0 and not re.search(r'\btls_cert\s*=|ssl_cert\s*=', conf.text, re.IGNORECASE):
        info("  No TLS certificate paths configured (TLS may be disabled)")

    # ---- 11. Listen port uniqueness ----------------------------------
    subsection("Listen port uniqueness")
    ports = re.findall(r'\bport\s*=\s*(\d+)\s*;', conf.text, re.IGNORECASE)
    seen_ports = set()
    dup_ports = False
    for p in ports:
        if p in seen_ports:
            warn(f"  Duplicate listen port: {p}")
            dup_ports = True
        seen_ports.add(p)
    if not dup_ports:
        ok(f"  {len(seen_ports)} listen port(s) — no duplicates")

    # ---- 12. Missing semicolons fix ----------------------------------
    subsection("Missing semicolons")
    # Look for patterns like:  key = value\n  (no semicolon before newline)
    # Exclude lines that are block openers/closers or already have ;
    semi_pat = re.compile(
        r'^(\s+\w[\w_]*\s*=\s*[^{}\n;]+)$',
        re.MULTILINE,
    )
    semi_count = 0
    def _add_semi(m):
        nonlocal semi_count, changed
        line = m.group(1)
        # Skip if it's a block header or inside a comment
        if line.strip().startswith('#') or line.strip().startswith('/*'):
            return m.group(0)
        semi_count += 1
        changed = True
        return line + ';'
    conf.text = semi_pat.sub(_add_semi, conf.text)
    if semi_count:
        ok(f"  Added {semi_count} missing semicolon(s)")
    else:
        ok("  No missing semicolons found")

    # ---- 13. GeoIP database presence check ---------------------------
    subsection("GeoIP databases")
    geoip_cfg = conf.get_geoip()
    geoip_issues = 0
    for field, label in (('country_db', 'Country DB'), ('asn_db', 'ASN DB'), ('city_db', 'City DB')):
        configured_path = (geoip_cfg or {}).get(field, '')
        auto_path = _geoip_find_default(field)
        if configured_path:
            if os.path.exists(configured_path):
                ok(f"  {label}: {configured_path}")
            else:
                warn(f"  {label}: configured path not found: {configured_path}")
                geoip_issues += 1
        elif auto_path:
            ok(f"  {label}: auto-detected at {auto_path}")
        else:
            if field == 'city_db':
                info(f"  {label}: not found (optional)")
            else:
                warn(f"  {label}: not found in default paths — GeoIP lookups will be skipped")
                geoip_issues += 1
    if geoip_issues == 0:
        ok("  GeoIP database check passed")

    # ---- 14. Save if anything changed --------------------------------
    print()
    if changed:
        conf.save()
        ok("Configuration saved with repairs applied.")
        print()
        if ircd:
            info("Re-running binary check after repairs…")
            result = subprocess.run(
                [ircd, "-configfile", conf.path, "-conftest"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=15,
            )
            output = result.stdout.decode("utf-8", errors="replace").strip()
            if output:
                for line in output.splitlines():
                    print(f"  {line}")
            if result.returncode == 0:
                ok("Config is now clean.")
            else:
                warn("Errors remain after automatic repair — manual editing may be needed.")
    else:
        ok("Nothing to repair — configuration looks good.")


def menu_repair_paths(conf):
    """
    Scan ircd.conf for paths that point outside the current install prefix
    (e.g. stale build_test or /usr/local references left over from a previous
    wizard run) and rewrite them to match conf.path's prefix.
    """
    section("Repair Paths")

    # Derive the target prefix from the current conf.path
    # conf.path is expected to be <prefix>/etc/ircd.conf
    prefix = os.path.dirname(os.path.dirname(os.path.abspath(conf.path)))
    etc    = os.path.join(prefix, "etc")
    info(f"Install prefix : {prefix}")
    info(f"Config file    : {conf.path}")
    print()

    # Keys to scan and the canonical path they should point to under <prefix>
    repairs = [
        # (conf-key-pattern, new_value)
        ("db_path",   os.path.join(etc, "services.db")),
        ("tls_cert",  os.path.join(etc, "tls", "server.crt")),
        ("tls_key",   os.path.join(etc, "tls", "server.key")),
    ]

    changed = False
    for key, canonical in repairs:
        # Extract current value from config text
        m = re.search(rf'{key}\s*=\s*"([^"]+)"', conf.text)
        if not m:
            continue
        current = m.group(1)
        if current == canonical:
            ok(f"{key}: already correct ({current})")
            continue
        warn(f"{key}: {current}")
        info(f"  → {canonical}")
        if prompt_yn(f"  Update {key}?", default="yes"):
            conf.text = conf.text[:m.start(1)] + canonical + conf.text[m.end(1):]
            ok(f"  {key} updated")
            changed = True

    if changed:
        conf.save()
        ok("Configuration saved with repaired paths.")
    else:
        ok("No path changes made.")


# ---------------------------------------------------------------------------
# First-time wizard
# ---------------------------------------------------------------------------

def _run_wizard_step(step_fn, *args, **kwargs):
    """Run a single wizard step, suppressing GoBack (already at beginning)."""
    try:
        step_fn(*args, **kwargs)
    except GoBack:
        pass


def wizard_new(conf, mode):
    bar = "═" * _W
    print()
    print(_cyan(f"╔{bar}╗"))
    title = f"  Ophion IRC Server — First-Time Setup Wizard  v{VERSION}"
    pad   = _W - len(title)
    print(_cyan("║") + _bold(_white(title)) + " " * pad + _cyan("║"))
    mode_line = f"  Mode: {mode.upper()}"
    pad2 = _W - len(mode_line)
    print(_cyan("║") + _yellow(mode_line) + " " * pad2 + _cyan("║"))
    print(_cyan(f"╚{bar}╝"))
    print()
    info("At any prompt type  " + _bold("b") + "  to go back to the previous section.")
    info("Type  " + _bold("exit") + "  at any prompt to quit immediately.")
    print()
    ok(f"Config will be saved to: {conf.path}")

    # ---- Offer to build first if the source tree is present ----------------
    src_root = _detect_source_root()
    if src_root:
        build_dir = os.path.join(src_root, "build")
        install_prefix = os.path.dirname(os.path.dirname(os.path.abspath(conf.path)))
        already_built = (
            os.path.isfile(os.path.join(build_dir, "tools", "ophion-mkfingerprint"))
            or os.path.isfile(os.path.join(build_dir, "tools", "ophion-mkdhparam"))
            or os.path.isfile(os.path.join(install_prefix, "bin", "ophion"))
        )
        if not already_built:
            print()
            section("Build Ophion First?")
            info("Some setup steps (TLS fingerprints, DH params) require compiled tools.")
            info("It is recommended to build Ophion before configuring it.")
            if prompt_yn("Build Ophion now before configuring?", default="yes", back=True):
                menu_build_install(prefix=install_prefix)
    # ------------------------------------------------------------------------

    # Build the list of wizard steps dynamically based on mode
    # Each step is (section_title_or_None, prompt_question_or_None, action_fn, action_args)
    # Where action_fn is called if the user confirms (or no prompt).
    def _step_serverinfo():   menu_serverinfo(conf, mode)

    def _step_admin():
        section("Server Administrator Contact")
        if prompt_yn("Set server administrator contact info (/ADMIN reply)?",
                     default="yes", back=True):
            menu_admin(conf, mode)

    def _step_listen():       menu_listen(conf, mode)
    def _step_classes():      menu_classes_auth(conf, mode)
    def _step_general():      menu_general(conf, mode)

    def _step_security():
        if mode != "simple":
            section("Security & Privacy")
            if prompt_yn("Configure security & privacy settings?", default="yes", back=True):
                menu_security(conf, mode)

    def _step_serverhide():
        if mode == "advanced":
            section("Server Hiding")
            if prompt_yn("Configure /LINKS topology privacy (serverhide)?",
                         default="no", back=True):
                menu_serverhide(conf, mode)

    def _step_sts():
        if mode in ("intermediate", "advanced"):
            section("STS — Strict Transport Security")
            info("STS forces IRC clients to always connect over TLS once they've seen it once.")
            if prompt_yn("Configure STS?", default="no", back=True):
                menu_sts(conf, mode)

    def _step_channels():
        section("Channel Limits & PROP / ACCESS")
        if prompt_yn("Configure channel limits and IRCX PROP/ACCESS?", default="yes", back=True):
            menu_channel_prop(conf, mode)

    def _step_services():
        section("Services")
        if prompt_yn("Configure services (nick/channel registration, memos, vhosts)?",
                     default="yes", back=True):
            menu_services(conf, mode)

    def _step_tls():
        section("SSL / TLS")
        if prompt_yn("Set up TLS/SSL now?", default="no", back=True):
            menu_tls(conf, mode)

    def _step_operators():
        section("IRC Operator Account")
        if prompt_yn("Add an IRC operator account now?", default="yes", back=True):
            menu_operators(conf)

    def _step_servers():
        section("Server Links")
        if prompt_yn("Add a server link (connect block)?", default="no", back=True):
            menu_servers(conf)

    def _step_ircx():
        section("IRCX Modules")
        if mode == "simple":
            info("Loading all recommended IRCX modules for a fully-featured server.")
            for mod in [
                "m_ircx_base", "m_ircx_modes", "m_ircx_auditorium", "m_ircx_whisper",
                "m_ircx_auth", "m_ircx_create", "m_ircx_listx", "m_ircx_modex",
                "m_ircx_oper", "m_ircx_oper_godmode", "m_ircx_prop",
                "m_ircx_prop_channel_builtins", "m_ircx_prop_user_profile",
                "m_ircx_prop_entity_account", "m_ircx_prop_entity_channel",
                "m_ircx_prop_entity_user", "m_ircx_prop_ownerkey", "m_ircx_prop_opkey",
                "m_ircx_prop_onjoin", "m_ircx_prop_onpart", "m_ircx_prop_member_of",
                "m_ircx_access", "m_ircx_event",
            ]:
                conf.ensure_loadmodule(mod)
            conf.upsert_general_key("oper_auto_op", "yes")
            conf.upsert_general_key("oper_kick_protection", "yes")
            ok("All recommended IRCX modules loaded")
        else:
            if prompt_yn("Configure IRCX modules now?", default="yes", back=True):
                menu_ircx_modules(conf)

    def _step_python():
        section("Python Modules")
        info("Python .py modules let you add IRC commands and hooks in Python 3.")
        if prompt_yn("Configure Python modules now?", default="no", back=True):
            menu_python_modules(conf)

    def _step_discord():
        section("Discord Bridge")
        info("The Discord bridge relays messages between IRC and a Discord server.")
        info("Features: markdown→IRC, @mention resolution, embed previews.")
        info("Requires: pip3 install 'websockets>=12.0' 'aiohttp>=3.9'")
        if prompt_yn("Configure the Discord bridge now?", default="no", back=True):
            menu_discord(conf)

    def _step_geoip():
        section("GeoIP")
        info("GeoIP enriches users with country, city, and ASN data.")
        info("Appears in WHOIS (344), PROP (COUNTRY/REGION/CITY/ASN/ASORG),")
        info("connection notices, and extbans ($G:CC, $N:ASN).")
        auto = any(_geoip_find_default(f) for f in ('country_db', 'asn_db', 'city_db'))
        if auto:
            info("GeoIP databases detected — auto-detection is active (no config block needed).")
            if prompt_yn("Configure custom GeoIP database paths?", default="no", back=True):
                menu_geoip(conf)
        else:
            warn("No GeoIP databases found in default paths.")
            etc_dir = os.path.dirname(os.path.abspath(conf.path))
            info(f"Databases will be downloaded to: {etc_dir}")
            if prompt_yn("Download GeoIP databases now (country + ASN)?", default="yes", back=True):
                downloaded = _geoip_download_databases(etc_dir,
                                                       fields=('country_db', 'asn_db'))
                if downloaded:
                    conf.upsert_geoip(**downloaded)
                    ok("geoip{} block updated in ircd.conf.")
                else:
                    warn("Download failed.  Install manually:")
                    info("  Arch:          sudo pacman -S libmaxminddb  (then download .mmdb files)")
                    info("  Debian/Ubuntu: sudo apt install geoipupdate && geoipupdate")
                    info("  Red Hat:       sudo dnf install geoipupdate && geoipupdate")

    def _step_newsd():
        section("News Bot")
        info("m_news.py is an in-process news bot delivering headlines from 19 RSS sources.")
        info("Config: etc/news.conf  —  Commands: !news [topic] [leaning]  !sources  !newshelp")
        if prompt_yn("Configure the news bot now?", default="no", back=True):
            menu_newsd(conf)

    def _step_spam():
        section("Spam Filter")
        info("The spam filter blocks content matching scored glob/regex patterns.")
        info("Operators can also add/remove rules live via /SPAMFILTER without REHASH.")
        if prompt_yn("Configure spam filter rules now?", default="no", back=True):
            menu_spamfilters(conf)

    def _step_dnsbl():
        section("Connection Filtering (DNSBL & IP Blocklists)")
        info("DNSBL zones query DNS to check connecting IPs against published blocklists.")
        info("iplist blocks download CIDR files locally for ultra-fast in-memory matching.")
        if prompt_yn("Configure DNSBL zones or IP blocklists now?", default="no", back=True):
            menu_dnsbl_iplist(conf)

    # Build the step sequence for this mode
    steps = [_step_serverinfo, _step_admin, _step_listen, _step_classes, _step_general]
    if mode != "simple":
        steps.append(_step_channels)
    steps.append(_step_services)
    if mode != "simple":
        steps += [_step_tls, _step_sts, _step_operators, _step_servers]
    else:
        steps.append(_step_operators)
    steps += [_step_security, _step_serverhide]
    steps.append(_step_ircx)
    if mode != "simple":
        steps += [_step_python, _step_discord]
    steps += [_step_geoip, _step_newsd, _step_spam]
    if mode != "simple":
        steps.append(_step_dnsbl)

    # Run steps with back-navigation support and a step-counter header
    total = len(steps)
    i = 0
    while i < len(steps):
        # Step-progress indicator printed before each step
        step_num = i + 1
        pct      = int(step_num / total * 20)
        bar      = _green("█" * pct) + _dim("░" * (20 - pct))
        print()
        print(_dim(f"  Step {step_num}/{total}  [{bar}]"))
        try:
            steps[i]()
            i += 1
        except GoBack:
            if i > 0:
                i -= 1
                info("Going back to previous section…")
            else:
                info("Already at the first section.")

    section("Save Configuration")
    conf.save()

    print()
    print(_cyan("╔" + "═" * _W + "╗"))
    done_line = "  Setup complete!"
    print(_cyan("║") + _bold(_green(done_line)) + " " * (_W - len(done_line)) + _cyan("║"))
    print(_cyan("╚" + "═" * _W + "╝"))
    print()

    # Detect whether we have an installed binary or need to build first
    ophion_bin = shutil.which("ophion")
    if ophion_bin:
        ok(f"Ophion binary : {ophion_bin}")
        print(f"  Start server  : {_bold(f'ophion -configfile {conf.path}')}")
    else:
        warn("The 'ophion' binary was not found in PATH.")
        info("Build and install Ophion before starting the server.")
        info("From the source tree:")
        info("  meson setup build && meson compile -C build && sudo meson install -C build")
        print()
        if prompt_yn("Build and install Ophion now?", default="yes"):
            install_prefix = os.path.dirname(os.path.dirname(conf.path))
            menu_build_install(prefix=install_prefix)
            ophion_bin = shutil.which("ophion")
            if ophion_bin:
                print()
                ok(f"Ophion installed: {ophion_bin}")
                print(f"  Start server: {_bold(f'ophion -configfile {conf.path}')}")
    print()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _print_startup_banner():
    """Print the full-width startup banner shown on every invocation."""
    bar  = "═" * _W
    mid1 = f"  Ophion IRC Server — Setup & Configuration Manager  v{VERSION}"
    mid2 = "  https://github.com/devinkbrown/ophion"
    pad1 = _W - len(mid1)
    pad2 = _W - len(mid2)
    print(_cyan(f"╔{bar}╗"))
    print(_cyan("║") + _bold(_white(mid1)) + " " * pad1 + _cyan("║"))
    print(_cyan("║") + _dim(mid2)          + " " * pad2 + _cyan("║"))
    print(_cyan(f"╚{bar}╝"))
    print()


def main():
    parser = argparse.ArgumentParser(
        prog="ophion-setup",
        description=(
            f"Ophion IRC server — setup, configuration, and build manager  v{VERSION}"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 setup.py                      first-time wizard\n"
            "  python3 setup.py --manage             manage existing config\n"
            "  python3 setup.py --mode advanced      full wizard\n"
            "  python3 setup.py --rebuild            incremental recompile\n"
            "  python3 setup.py --nuke               clean wipe + rebuild\n"
            "  python3 setup.py --checkconf          validate ircd.conf\n"
            "  python3 setup.py --check-deps         report missing deps\n"
            "  python3 setup.py --version            print version\n"
        ),
    )
    parser.add_argument("--version", "-V", action="store_true",
                        help=f"Print version ({VERSION}) and exit")
    parser.add_argument("--config", "-c", default=None,
                        help="Path to ircd.conf  (auto-detected if omitted)")
    parser.add_argument("--mode", "-m",
                        choices=["simple", "intermediate", "advanced"], default=None,
                        help="Wizard depth  (simple | intermediate | advanced)")
    parser.add_argument("--manage", action="store_true",
                        help="Open the management menu for an existing config")
    parser.add_argument("--build", action="store_true",
                        help="Go straight to the build & install wizard")
    parser.add_argument("--rebuild", action="store_true",
                        help="Rebuild from existing build dir (after git pull); skips meson setup")
    parser.add_argument("--nuke", action="store_true",
                        help="Delete build tree + installed binaries/modules/logs, "
                             "then do a full clean meson setup + compile + install")
    parser.add_argument("--nuke-debug", action="store_true",
                        help="Like --nuke but forces --buildtype=debug (development builds)")
    parser.add_argument("--build-type", metavar="TYPE",
                        choices=["release", "debugoptimized", "debug"],
                        default=None,
                        help="Meson build type: release (default) | debugoptimized | debug")
    parser.add_argument("--test", action="store_true",
                        help="Open the test runner menu (unit / smoke / stress tests)")
    parser.add_argument("--check-deps", action="store_true",
                        help="Check build dependencies and exit")
    parser.add_argument("--checkconf", action="store_true",
                        help="Check and auto-repair ircd.conf, then exit")
    args = parser.parse_args()

    # ---- Version ----------------------------------------------------------
    if args.version:
        print(f"ophion-setup {VERSION}")
        sys.exit(0)

    _print_startup_banner()

    # ---- Config-check / repair mode ----------------------------------------
    if args.checkconf:
        conf_path = args.config
        if conf_path is None:
            install_root = _detect_install_root()
            if install_root:
                conf_path = os.path.join(install_root, "etc", "ircd.conf")
            else:
                conf_path = DEFAULT_CONF
        conf = IrcdConf(conf_path)
        menu_check_config(conf)
        sys.exit(0)

    # ---- Dependency-check-only mode ----------------------------------------
    if args.check_deps:
        all_ok, missing = show_dep_status()
        if all_ok:
            ok("All build dependencies are present.")
        else:
            err(f"Missing: {', '.join(sorted(missing))}")
            _, _, pkg_manager, _ = _detect_platform()
            info(f"Package manager detected: {pkg_manager or 'unknown'}")
        sys.exit(0 if all_ok else 1)

    # ---- Build-only mode ---------------------------------------------------
    if args.build:
        menu_build_install(build_type=args.build_type)
        return

    # ---- Rebuild mode (after git pull) -------------------------------------
    if args.rebuild:
        menu_rebuild()
        return

    # ---- Nuke-and-rebuild mode ---------------------------------------------
    if args.nuke:
        menu_nuke_rebuild(build_type=args.build_type)
        return

    # ---- Nuke-debug shorthand ----------------------------------------------
    if args.nuke_debug:
        menu_nuke_rebuild(build_type="debug")
        return

    # ---- Test runner mode --------------------------------------------------
    if args.test:
        menu_run_tests()
        return

    # ---- Auto-detect config path -------------------------------------------
    conf_path = args.config
    prefix_deferred = False
    if conf_path is None:
        # If running from an install tree, use the installed etc/ directory
        install_root = _detect_install_root()
        if install_root:
            conf_path = os.path.join(install_root, "etc", "ircd.conf")
        else:
            # Fall back to the meson-substituted default (may contain @…@)
            conf_path = DEFAULT_CONF
            if "@" in conf_path:
                # Running from the source tree — defer prefix question until
                # after the user has chosen a configuration depth.
                prefix_deferred = True

    if not prefix_deferred:
        conf = IrcdConf(conf_path)

        # ---- --manage flag: go straight to the management menu -------------
        if args.manage:
            menu_main(conf)
            return

        # ---- No explicit mode: let the user choose what to do --------------
        if not args.mode:
            conf_exists = os.path.exists(conf_path)
            if conf_exists:
                print(_bold(f"  Configuration found: {conf_path}"))
                print()
                print("  1) Manage existing configuration")
                print("  2) Run the first-time setup wizard (generate new config)")
                print()
                pick = prompt("Choice", default="1", choices=["1", "2"])
                if pick == "1":
                    menu_main(conf)
                    return
                # pick == "2": fall through to the wizard below
            # No config at all → fall through to the wizard automatically

    # ---- First-time wizard -------------------------------------------------
    info("This wizard will create a working ircd.conf for you.")
    info("Re-run at any time with:  " + _bold("ophion-setup --manage"))
    print()

    # Quick dependency check on first run so the user knows before they start
    ophion_bin = shutil.which("ophion")
    if not ophion_bin:
        _all_ok, _missing = check_deps()
        if not _all_ok:
            warn("Some build dependencies are missing:")
            for _m in sorted(_missing):
                print(f"    {_yellow('▸')} {_m:20s} {_OPHION_DEPS[_m][7]}")
            print()
            info("Install them via  " + _bold("ophion-setup --build") + "  or choose")
            info("'Build & Install' (option 19) from the main menu.")
            info("Continuing to configuration regardless…")
            print()

    if args.mode:
        mode = args.mode
    else:
        _divider("Wizard depth")
        print("    1) simple        just the essentials to get the server running")
        print("    2) intermediate  TLS, flood limits, services, server links, PROXY v2")
        print("    3) advanced      every option: PROP, MSEQ, GeoIP, Discord, DNSBL")
        print()
        mode = prompt("Depth", default="simple",
                      choices=["simple", "intermediate", "advanced"])

    # ---- Install prefix (asked after depth when running from source tree) ---
    if prefix_deferred:
        print()
        _divider("Install location")
        print("    1) Home directory  ~/ircd         (recommended for single-user)")
        print("    2) System-wide     /usr/local      (needs sudo for install step)")
        print("    3) Custom prefix")
        print()
        pchoice = prompt("Install location", default="1",
                         choices=["1", "2", "3"])
        if pchoice == "1":
            raw = os.path.expanduser("~/ircd")
        elif pchoice == "2":
            raw = "/usr/local"
        else:
            raw = prompt("Prefix path", default="/opt/ophion")
        conf_path = os.path.join(raw, "etc", "ircd.conf")
        conf = IrcdConf(conf_path)

    wizard_new(conf, mode)


if __name__ == "__main__":
    main()
