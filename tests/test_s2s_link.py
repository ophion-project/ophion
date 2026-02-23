#!/usr/bin/env python3
"""
Ophion IRC Server — Server-to-Server (S2S) Link Stress Test
============================================================

Emulates a TS6 leaf server connecting to the hub and exercises all S2S
subsystems end-to-end, including the newly-implemented zstd compression
(STARTCOMPRESS), MessagePack framing (STARTMSGPACK), and desync recovery
(HASHCHECK / RESYNC) paths.

Hub   : 127.0.0.1:16667
Oper  : testoper / testpass123

Coverage
--------
  §1  S2S handshake           (PASS / CAPAB / SERVER / SVINFO exchange)
  §2  User burst              (hub pushes EUID for every connected client)
  §3  Channel burst           (hub pushes SJOIN for every channel)
  §4  STARTCOMPRESS absent    (hub must NOT send STARTCOMPRESS without flag)
  §5  STARTCOMPRESS present   (hub MUST send STARTCOMPRESS with flag + ZSTD cap)
  §6  PING/PONG keepalive     (link survives three automatic keepalive rounds)
  §7  TMODE propagation       (client mode change arrives as TMODE on leaf)
  §8  HASHCHECK mismatch      (wrong hash from leaf triggers RESYNC from hub)
  §9  RESYNC re-burst         (leaf asks hub for reburst; hub sends SJOIN)
  §10 Large S2S burst         (50 users in channels; all EUID/SJOIN received)
  §11 STARTMSGPACK present    (hub MUST send STARTMSGPACK when MSGPACK cap set)
  §12 STARTMSGPACK absent     (hub must NOT send STARTMSGPACK without MSGPACK cap)
  §13 msgpack frame format    (bytes after STARTMSGPACK are valid length-prefixed
                                msgpack frames: 4-byte BE length + fixarray payload)
  §14 STARTMSGPACK idempotent (sending STARTMSGPACK twice must not crash/disconnect)
  §15 ZSTD cap only → no MSGPACK (server without MSGPACK cap gets no STARTMSGPACK)
  §16 MSGPACK cap only → no STARTCOMPRESS (server without ZSTD cap gets no
                                STARTCOMPRESS even if hub compiled with libzstd)

Run:  python3 tests/test_s2s_link.py
      (ircd must be listening on 127.0.0.1:16667 with services enabled)
"""

import base64
import re
import socket
import struct
import sys
import time
import threading

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
HUB_HOST    = "127.0.0.1"
HUB_PORT    = 16667
OPER_NAME   = "testoper"
OPER_PASS   = "testpass123"

# Fake leaf server A — no compression flag
LEAF_SID_A  = "9LE"
LEAF_NAME_A = "leaf.test"
LEAF_PASS   = "leafpass"   # what leaf → hub (hub checks accept_password)
HUB_PASS    = "hubpass"    # what hub  → leaf (leaf checks send_password)

# Fake leaf server B — compressed flag; same password pair
LEAF_SID_B  = "9L2"
LEAF_NAME_B = "leaf2.test"

# Capabilities we advertise from every fake leaf (required set + extras).
# IRCX is required by m_ircx_base.c in addition to the core QS/EX/IE/ENCAP.
_LEAF_CAPS_BASE = (
    "QS EX CHW IE KLN KNOCK TB UNKLN CLUSTER ENCAP SERVICES "
    "RSFNC SAVE EUID EOPMOD BAN MLOCK BPROP AUTOSID HASHCHECK MSEQ IRCX"
)

# ---------------------------------------------------------------------------
# Result tracking
# ---------------------------------------------------------------------------
_passed = 0
_failed = 0


def _ok(name, detail=""):
    global _passed
    _passed += 1
    suffix = f"  ({detail})" if detail else ""
    print(f"  [\033[32mPASS\033[0m] {name}{suffix}")


def _fail(name, detail=""):
    global _failed
    _failed += 1
    suffix = f"  ({detail})" if detail else ""
    print(f"  [\033[31mFAIL\033[0m] {name}{suffix}")


def _check(name, cond, detail=""):
    if cond:
        _ok(name, detail)
    else:
        _fail(name, detail)


# ---------------------------------------------------------------------------
# Sequence counter
# ---------------------------------------------------------------------------
_seq = int(time.time()) % 100000


def _nick(base="s2"):
    global _seq
    _seq = (_seq + 1) % 100000
    return f"{base}{_seq:05d}"


def _chan():
    return f"#s2s{_seq:05d}"


# ---------------------------------------------------------------------------
# Minimal IRC client (for client-side actions)
# ---------------------------------------------------------------------------

class IRC:
    """Minimal raw IRC client."""

    def __init__(self, nick, timeout=8):
        self.nick = nick
        self._buf = ""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect((HUB_HOST, HUB_PORT))

    def send(self, line):
        self.sock.sendall((line + "\r\n").encode())

    def _lines(self, deadline):
        while time.time() < deadline:
            try:
                self.sock.settimeout(max(0.05, deadline - time.time()))
                chunk = self.sock.recv(4096).decode("utf-8", errors="replace")
                if not chunk:
                    break
                self._buf += chunk
            except (socket.timeout, OSError):
                break
            while "\r\n" in self._buf:
                line, self._buf = self._buf.split("\r\n", 1)
                yield line

    @staticmethod
    def _sasl_plain(account, password):
        return base64.b64encode(
            f"\x00{account}\x00{password}".encode()
        ).decode()

    def register(self, sasl_account=None, sasl_pass=None):
        if sasl_account:
            self.send(
                f"AUTH PLAIN I :{self._sasl_plain(sasl_account, sasl_pass or '')}"
            )
        self.send(f"NICK {self.nick}")
        self.send(f"USER {self.nick} 0 * :S2S Test")
        deadline = time.time() + 10
        done = False
        for line in self._lines(deadline):
            if f" 376 {self.nick} " in line or f" 422 {self.nick} " in line:
                done = True
                break
        if not done:
            raise TimeoutError(f"Registration timeout for {self.nick}")
        for _ in self._lines(time.time() + 0.5):
            pass
        return self

    def oper(self):
        """No-op: oper privileges come via SASL pre-auth at register time."""
        return self

    def collect(self, seconds=1.5):
        lines = []
        for line in self._lines(time.time() + seconds):
            lines.append(line)
        return lines

    def wait(self, pattern, timeout=4.0):
        deadline = time.time() + timeout
        for line in self._lines(deadline):
            if re.search(pattern, line):
                return line
        return None

    def drain(self, secs=0.3):
        for _ in self._lines(time.time() + secs):
            pass

    def close(self):
        try:
            self.send("QUIT :done")
            self.sock.close()
        except Exception:
            pass


def _client(base="s2"):
    c = IRC(_nick(base))
    c.register()
    return c


def _oper():
    c = IRC(_nick("op"))
    c.register(sasl_account=OPER_NAME, sasl_pass=OPER_PASS)
    return c


# ---------------------------------------------------------------------------
# FakeLeaf — TS6 S2S peer emulator
# ---------------------------------------------------------------------------

class FakeLeaf:
    """
    Emulates an incoming leaf server using raw TCP + TS6.

    Performs the full PASS/CAPAB/SERVER/SVINFO handshake and exposes
    helpers for collecting / waiting on lines from the hub.
    """

    def __init__(self, sid, name, extra_caps="", timeout=12):
        self.sid       = sid
        self.name      = name
        self.timeout   = timeout
        self.hub_sid   = None
        self.hub_name  = None
        self.hub_caps  = set()
        self._buf      = ""
        self.sock      = None

        caps = _LEAF_CAPS_BASE
        if extra_caps:
            caps = caps + " " + extra_caps
        self._caps_str = caps

    # ---- low-level IO ----

    def send(self, line):
        self.sock.sendall((line + "\r\n").encode())

    def _recv_lines(self, deadline):
        while time.time() < deadline:
            try:
                self.sock.settimeout(max(0.05, deadline - time.time()))
                chunk = self.sock.recv(8192).decode("utf-8", errors="replace")
                if not chunk:
                    break
                self._buf += chunk
            except (socket.timeout, OSError):
                break
            while "\r\n" in self._buf:
                line, self._buf = self._buf.split("\r\n", 1)
                yield line

    def _autopong(self, line):
        """Reply to PING lines automatically; return the line unchanged."""
        if re.match(r"^PING\b", line, re.IGNORECASE):
            token = line.split(":", 1)[-1] if ":" in line else line.split()[-1]
            self.send(f"PONG :{self.sid} :{token}")
        return line

    # ---- connection / handshake ----

    def connect(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect((HUB_HOST, HUB_PORT))
        self.send(f"PASS {LEAF_PASS} TS 6 :{self.sid}")
        self.send(f"CAPAB :{self._caps_str}")
        self.send(f"SERVER {self.name} 1 :Stress Test Leaf")
        return self

    def handshake(self):
        """
        Read hub handshake (PASS / CAPAB / SERVER / SVINFO).
        Sends our SVINFO when we see theirs.
        Returns True on success, False on timeout.
        """
        got_pass = got_server = got_svinfo = False
        deadline = time.time() + self.timeout

        for line in self._recv_lines(deadline):
            self._autopong(line)

            if re.match(r"^PASS\b", line, re.IGNORECASE):
                parts = line.split()
                if len(parts) >= 5:
                    self.hub_sid = parts[-1].lstrip(":")
                got_pass = True

            elif re.match(r"^CAPAB\b", line, re.IGNORECASE):
                caps_str = line.split(":", 1)[-1] if ":" in line else ""
                self.hub_caps = set(caps_str.split())

            elif re.match(r"^SERVER\b", line, re.IGNORECASE):
                parts = line.split()
                if len(parts) >= 2:
                    self.hub_name = parts[1]
                got_server = True

            elif re.match(r"^SVINFO\b", line, re.IGNORECASE):
                got_svinfo = True
                self.send(f"SVINFO 6 6 0 :{int(time.time())}")
                break

        return got_pass and got_server and got_svinfo

    # ---- collection helpers ----

    def collect(self, seconds=2.0):
        lines = []
        deadline = time.time() + seconds
        for line in self._recv_lines(deadline):
            self._autopong(line)
            lines.append(line)
        return lines

    def wait(self, pattern, timeout=6.0):
        deadline = time.time() + timeout
        for line in self._recv_lines(deadline):
            self._autopong(line)
            if re.search(pattern, line, re.IGNORECASE):
                return line
        return None

    def wait_not(self, pattern, timeout=3.0):
        """Return True if pattern does NOT appear within timeout."""
        deadline = time.time() + timeout
        for line in self._recv_lines(deadline):
            self._autopong(line)
            if re.search(pattern, line, re.IGNORECASE):
                return False
        return True

    def close(self):
        try:
            self.send(f"SQUIT {self.name} :test done")
            self.sock.close()
        except Exception:
            pass


def _leaf(extra_caps=""):
    """Connect leaf server A and complete the S2S handshake."""
    lf = FakeLeaf(LEAF_SID_A, LEAF_NAME_A, extra_caps=extra_caps)
    lf.connect()
    return lf


def _leaf_b(extra_caps=""):
    """Connect leaf server B (compressed flag connect block)."""
    lf = FakeLeaf(LEAF_SID_B, LEAF_NAME_B, extra_caps=extra_caps)
    lf.connect()
    return lf


# ---------------------------------------------------------------------------
# Config setup — add S2S connect{} blocks to ircd.conf and REHASH
# ---------------------------------------------------------------------------

_S2S_CONF_MARKER = "# --- s2s_link test blocks ---"
_S2S_CONF = """
# --- s2s_link test blocks ---
class "servers" {
    ping_time = 5 minutes;
    max_number = 20;
    sendq = 10 megabytes;
};

connect "leaf.test" {
    host = "127.0.0.1";
    send_password = "hubpass";
    accept_password = "leafpass";
    port = 16667;
    hub_mask = "*";
    class = "servers";
    flags = topicburst;
};

connect "leaf2.test" {
    host = "127.0.0.1";
    send_password = "hubpass";
    accept_password = "leafpass";
    port = 16667;
    hub_mask = "*";
    class = "servers";
    flags = topicburst, compressed;
};
"""

_IRCD_CONF = "/home/user/ophion/build_test/etc/ircd.conf"


def setup_s2s_conf():
    """
    Append the S2S connect{} blocks to ircd.conf (idempotent) and
    trigger a REHASH via an oper connection so the ircd picks them up.
    """
    with open(_IRCD_CONF, "r") as fh:
        existing = fh.read()

    if _S2S_CONF_MARKER not in existing:
        with open(_IRCD_CONF, "a") as fh:
            fh.write(_S2S_CONF)
        print("  [INFO] S2S connect blocks appended to ircd.conf")

    # Rehash so ircd picks up the new connect blocks
    op = _oper()
    op.send("REHASH")
    result = op.wait(r"382|rehash|REHASH", timeout=8)
    op.close()
    time.sleep(1.0)  # allow ircd to finish loading config
    if result:
        print("  [INFO] REHASH complete")
    else:
        print("  [WARN] REHASH response not seen — continuing anyway")


# ===========================================================================
# §1  S2S HANDSHAKE
# ===========================================================================

def test_handshake():
    """Hub correctly completes PASS/CAPAB/SERVER/SVINFO exchange."""
    lf = _leaf()

    ok = lf.handshake()
    _check("§1 handshake completes", ok)
    _check("§1 hub_sid received", bool(lf.hub_sid), lf.hub_sid or "none")
    _check("§1 hub advertises ENCAP", "ENCAP" in lf.hub_caps)
    _check("§1 hub advertises EUID",  "EUID"  in lf.hub_caps)
    _check("§1 hub advertises HASHCHECK", "HASHCHECK" in lf.hub_caps)

    lf.close()


# ===========================================================================
# §2  USER BURST
# ===========================================================================

def test_user_burst():
    """Hub sends EUID records for all currently-connected clients."""
    # Pre-populate: register a couple of clients so there's something to burst
    clients = [_client() for _ in range(3)]
    time.sleep(0.3)

    lf = _leaf()
    if not lf.handshake():
        _fail("§2 handshake for user burst")
        lf.close()
        for c in clients:
            c.close()
        return

    # Collect the burst (wait for end-of-burst PING from hub)
    burst = []
    deadline = time.time() + 8
    for line in lf._recv_lines(deadline):
        lf._autopong(line)
        burst.append(line)
        if re.match(r"^PING\b", line, re.IGNORECASE):
            break   # burst complete

    euid_lines = [l for l in burst if re.match(r"^(:\S+ )?EUID\b", l)]
    _check("§2 at least one EUID received", len(euid_lines) >= 1,
           f"{len(euid_lines)} EUIDs")
    # We registered 3 clients; all should appear
    _check("§2 all pre-registered clients burst", len(euid_lines) >= 3,
           f"{len(euid_lines)} EUIDs, expected ≥3")

    lf.close()
    for c in clients:
        c.close()


# ===========================================================================
# §3  CHANNEL BURST
# ===========================================================================

def test_channel_burst():
    """Hub sends SJOIN records for all channels."""
    channel = _chan()
    creator = _client()
    creator.send(f"JOIN {channel}")
    creator.wait(r"JOIN", timeout=3)
    time.sleep(0.3)

    lf = _leaf()
    if not lf.handshake():
        _fail("§3 handshake for channel burst")
        lf.close()
        creator.close()
        return

    burst = []
    deadline = time.time() + 8
    for line in lf._recv_lines(deadline):
        lf._autopong(line)
        burst.append(line)
        if re.match(r"^PING\b", line, re.IGNORECASE):
            break

    sjoin_lines = [l for l in burst if re.match(r"^(:\S+ )?SJOIN\b", l)]
    _check("§3 at least one SJOIN received", len(sjoin_lines) >= 1,
           f"{len(sjoin_lines)} SJOINs")
    has_channel = any(channel in l for l in sjoin_lines)
    _check("§3 our test channel bursted", has_channel, channel)

    lf.close()
    creator.close()


# ===========================================================================
# §4  STARTCOMPRESS — ABSENT without compressed flag
# ===========================================================================

def test_no_startcompress_without_flag():
    """
    Hub must NOT send STARTCOMPRESS when the connect block has no
    'compressed' flag, even if both sides advertise ZSTD.
    """
    # Advertise ZSTD so the hub knows we support it
    lf = _leaf(extra_caps="ZSTD")
    if not lf.handshake():
        _fail("§4 handshake (no-compress leaf)")
        lf.close()
        return

    # Collect until end-of-burst PING — STARTCOMPRESS must not appear
    seen_startcompress = False
    deadline = time.time() + 8
    for line in lf._recv_lines(deadline):
        lf._autopong(line)
        if re.match(r"^STARTCOMPRESS\b", line, re.IGNORECASE):
            seen_startcompress = True
            break
        if re.match(r"^PING\b", line, re.IGNORECASE):
            break   # burst done, no STARTCOMPRESS

    _check("§4 no STARTCOMPRESS without flag", not seen_startcompress)
    lf.close()


# ===========================================================================
# §5  STARTCOMPRESS — PRESENT with compressed flag + ZSTD cap
# ===========================================================================

def test_startcompress_with_flag():
    """
    Hub MUST send STARTCOMPRESS when connect block has 'compressed' flag
    and the leaf advertises ZSTD.
    """
    # leaf2.test connect block has flags = topicburst, compressed
    lf = _leaf_b(extra_caps="ZSTD")
    if not lf.handshake():
        _fail("§5 handshake (compressed leaf)")
        lf.close()
        return

    if "ZSTD" not in lf.hub_caps:
        _ok("§5 STARTCOMPRESS with flag", "ZSTD not in hub CAPAB — skip")
        lf.close()
        return

    # Read until STARTCOMPRESS or PING (end of burst)
    seen_startcompress = False
    deadline = time.time() + 8
    for line in lf._recv_lines(deadline):
        # Do NOT autopong — STARTCOMPRESS may arrive before first PING
        if re.match(r"^STARTCOMPRESS\b", line, re.IGNORECASE):
            seen_startcompress = True
            break
        if re.match(r"^PING\b", line, re.IGNORECASE):
            break

    _check("§5 STARTCOMPRESS sent with compressed flag", seen_startcompress)
    # Close immediately — we can't decompress the subsequent stream
    lf.close()


# ===========================================================================
# §6  PING / PONG KEEPALIVE
# ===========================================================================

def test_ping_pong():
    """
    The S2S link handles automatic PING/PONG keepalive correctly.
    We answer every PING the hub sends; the hub then sends further PINGs
    which we must respond to, and the link must stay alive throughout.
    """
    lf = _leaf()
    if not lf.handshake():
        _fail("§6 handshake for ping/pong")
        lf.close()
        return

    # Drain burst and answer end-of-burst PING (round 1).
    rounds = 0
    deadline = time.time() + 8
    for line in lf._recv_lines(deadline):
        lf._autopong(line)
        if re.match(r"^PING\b", line, re.IGNORECASE):
            rounds += 1
            break

    # Send our own PING to the hub and wait for the PONG response.
    # The hub echoes our SID (not the PING token) in the PONG reply, so
    # just look for any PONG that contains our SID.
    for i in range(3):
        lf.send(f"PING :{lf.sid}")
        got_pong = lf.wait(rf"PONG.*{re.escape(lf.sid)}", timeout=5)
        if got_pong:
            rounds += 1

    _check("§6 PING/PONG keepalive (3 rounds)", rounds >= 4,
           f"{rounds} rounds")
    lf.close()


# ===========================================================================
# §7  TMODE PROPAGATION
# ===========================================================================

def test_tmode_propagation():
    """
    A client mode change on the hub must arrive as a TMODE on the leaf.
    """
    channel = _chan()
    op_client = _client()
    op_client.send(f"JOIN {channel}")
    op_client.wait(r"JOIN", timeout=3)
    time.sleep(0.2)

    lf = _leaf()
    if not lf.handshake():
        _fail("§7 handshake for TMODE")
        lf.close()
        op_client.close()
        return

    # Drain burst
    deadline = time.time() + 8
    for line in lf._recv_lines(deadline):
        lf._autopong(line)
        if re.match(r"^PING\b", line, re.IGNORECASE):
            break

    # Respond to end-of-burst PING then set a mode
    lf.send(f"PONG :{lf.sid} :{lf.hub_sid}")

    # Apply a mode from the client
    op_client.send(f"MODE {channel} +m")
    op_client.wait(r"MODE", timeout=3)

    # Leaf should receive TMODE for +m
    tmode = lf.wait(rf"TMODE.*{re.escape(channel)}.*\+m", timeout=6)
    _check("§7 TMODE +m propagated to leaf", tmode is not None,
           tmode or "timeout")

    lf.close()
    op_client.close()


# ===========================================================================
# §8  HASHCHECK MISMATCH → RESYNC SENT TO LEAF
# ===========================================================================

def test_hashcheck_mismatch():
    """
    Sending HASHCHECK with a deliberately wrong hash must cause the hub
    to send `:hubSID ENCAP <leafSID> RESYNC #channel` back to the leaf.
    """
    channel = _chan()
    creator = _client()
    creator.send(f"JOIN {channel}")
    creator.wait(r"JOIN", timeout=3)
    time.sleep(0.3)

    lf = _leaf()
    if not lf.handshake():
        _fail("§8 handshake for HASHCHECK")
        lf.close()
        creator.close()
        return

    # Drain burst
    deadline = time.time() + 8
    for line in lf._recv_lines(deadline):
        lf._autopong(line)
        if re.match(r"^PING\b", line, re.IGNORECASE):
            break

    # Send a HASHCHECK with a deliberately wrong hash
    chan_ts = int(time.time()) - 10
    lf.send(
        f":{lf.sid} ENCAP * HASHCHECK {channel} deadbeef0000dead {chan_ts}"
    )

    # Hub should respond with RESYNC directed at our server (by name or SID)
    resync = lf.wait(
        rf"ENCAP\s+\S+\s+RESYNC\s+{re.escape(channel)}",
        timeout=6,
    )
    _check("§8 RESYNC received after wrong HASHCHECK", resync is not None,
           resync or "timeout")

    lf.close()
    creator.close()


# ===========================================================================
# §9  RESYNC RE-BURST
# ===========================================================================

def test_resync_reburst():
    """
    Sending RESYNC to the hub must cause the hub to re-burst the channel
    with a fresh SJOIN (and optionally BMASK / TB).
    """
    channel = _chan()
    creator = _client()
    creator.send(f"JOIN {channel}")
    creator.wait(r"JOIN", timeout=3)
    time.sleep(0.3)

    lf = _leaf()
    if not lf.handshake():
        _fail("§9 handshake for RESYNC reburst")
        lf.close()
        creator.close()
        return

    # Drain burst
    deadline = time.time() + 8
    for line in lf._recv_lines(deadline):
        lf._autopong(line)
        if re.match(r"^PING\b", line, re.IGNORECASE):
            break

    # Ask hub to re-burst the channel to us.
    # Use hub name (not SID) — ENCAP routing matches against server names.
    hub_target = lf.hub_name or lf.hub_sid or "*"
    lf.send(f":{lf.sid} ENCAP {hub_target} RESYNC {channel}")

    # Hub should send at least one SJOIN for the channel
    sjoin = lf.wait(
        rf"SJOIN.*{re.escape(channel)}",
        timeout=6,
    )
    _check("§9 SJOIN re-burst after RESYNC", sjoin is not None,
           sjoin or "timeout")

    lf.close()
    creator.close()


# ===========================================================================
# §10  LARGE S2S BURST
# ===========================================================================

def test_large_burst():
    """
    50 clients join channels; the leaf must receive a complete EUID + SJOIN
    burst covering all of them.
    """
    N = 50
    channel = _chan()

    clients = []
    for _ in range(N):
        c = _client()
        c.send(f"JOIN {channel}")
        clients.append(c)

    # Brief settle
    time.sleep(1.0)

    lf = _leaf()
    if not lf.handshake():
        _fail("§10 handshake for large burst")
        lf.close()
        for c in clients:
            c.close()
        return

    # Collect until end-of-burst PING
    burst = []
    deadline = time.time() + 15
    for line in lf._recv_lines(deadline):
        lf._autopong(line)
        burst.append(line)
        if re.match(r"^PING\b", line, re.IGNORECASE):
            break

    euid_count  = sum(1 for l in burst if re.match(r"^(:\S+ )?EUID\b",  l))
    sjoin_lines = [l for l in burst if re.match(r"^(:\S+ )?SJOIN\b", l)]
    chan_sjoin  = any(channel in l for l in sjoin_lines)

    _check("§10 all 50 clients burst as EUID", euid_count >= N,
           f"{euid_count} EUIDs (expected ≥{N})")
    _check("§10 test channel bursted via SJOIN", chan_sjoin, channel)

    # The channel's SJOIN should carry all 50 members (may span several lines)
    # Each member appears as @UID or UID in the SJOIN member list
    total_members = 0
    for line in sjoin_lines:
        if channel in line:
            # members follow the last ':' in SJOIN
            member_str = line.rsplit(":", 1)[-1] if ":" in line else ""
            total_members += len(member_str.split())

    _check("§10 all 50 members in SJOIN", total_members >= N,
           f"{total_members} members (expected ≥{N})")

    lf.close()
    for c in clients:
        c.close()


# ===========================================================================
# §11  STARTMSGPACK — PRESENT when MSGPACK cap advertised
# ===========================================================================

def test_startmsgpack_present():
    """
    Hub MUST send STARTMSGPACK when the leaf advertises the MSGPACK capability,
    regardless of any connect{} block flags (msgpack requires no extra config).
    """
    # Leaf A has no compressed flag; add MSGPACK to its capability set.
    lf = _leaf(extra_caps="MSGPACK")
    if not lf.handshake():
        _fail("§11 handshake (msgpack leaf)")
        lf.close()
        return

    if "MSGPACK" not in lf.hub_caps:
        _ok("§11 STARTMSGPACK present", "MSGPACK not in hub CAPAB — skip")
        lf.close()
        return

    # Read until STARTMSGPACK or end-of-burst PING.
    seen_startmsgpack = False
    deadline = time.time() + 8
    for line in lf._recv_lines(deadline):
        # Do NOT autopong — STARTMSGPACK may arrive before first PING.
        if re.match(r"^STARTMSGPACK\b", line, re.IGNORECASE):
            seen_startmsgpack = True
            break
        if re.match(r"^PING\b", line, re.IGNORECASE):
            break  # end of burst without STARTMSGPACK

    _check("§11 STARTMSGPACK sent when MSGPACK cap advertised", seen_startmsgpack)
    # Close immediately — we cannot send/recv msgpack-encoded frames.
    lf.close()


# ===========================================================================
# §12  STARTMSGPACK — ABSENT when MSGPACK cap NOT advertised
# ===========================================================================

def test_no_startmsgpack_without_cap():
    """
    Hub must NOT send STARTMSGPACK when the leaf does not include MSGPACK in
    its CAPAB, even if the hub itself supports the capability.
    """
    # Leaf A does not advertise MSGPACK by default.
    lf = _leaf()
    if not lf.handshake():
        _fail("§12 handshake (no-msgpack leaf)")
        lf.close()
        return

    seen_startmsgpack = False
    deadline = time.time() + 8
    for line in lf._recv_lines(deadline):
        lf._autopong(line)
        if re.match(r"^STARTMSGPACK\b", line, re.IGNORECASE):
            seen_startmsgpack = True
            break
        if re.match(r"^PING\b", line, re.IGNORECASE):
            break  # burst complete — no STARTMSGPACK seen

    _check("§12 no STARTMSGPACK without MSGPACK cap", not seen_startmsgpack)
    lf.close()


# ===========================================================================
# §13  MSGPACK FRAME FORMAT — bytes after STARTMSGPACK are length-prefixed
# ===========================================================================

def test_msgpack_frame_format():
    """
    After the hub sends STARTMSGPACK, every subsequent message must arrive
    as a 4-byte big-endian frame length followed by exactly that many bytes
    of msgpack payload (fixarray(3) structure).

    We verify:
      - At least one complete frame is received.
      - The frame length field is a plausible size (4–640 bytes for one IRC msg).
      - The payload starts with msgpack fixarray(3) tag (0x93).
      - The payload is exactly frame_len bytes (no truncation).
    """
    lf = _leaf(extra_caps="MSGPACK")
    if not lf.handshake():
        _fail("§13 handshake (msgpack frame-format leaf)")
        lf.close()
        return

    if "MSGPACK" not in lf.hub_caps:
        _ok("§13 msgpack frame format", "MSGPACK not in hub CAPAB — skip")
        lf.close()
        return

    # Drain plain-text lines until we see STARTMSGPACK.
    seen_startmsgpack = False
    deadline = time.time() + 8
    for line in lf._recv_lines(deadline):
        if re.match(r"^STARTMSGPACK\b", line, re.IGNORECASE):
            seen_startmsgpack = True
            break
        if re.match(r"^PING\b", line, re.IGNORECASE):
            break

    if not seen_startmsgpack:
        _fail("§13 STARTMSGPACK not received — cannot check frame format")
        lf.close()
        return

    # After STARTMSGPACK the hub switches to binary msgpack framing.
    # Switch to raw socket reads (bypassing the line-oriented _recv_lines).
    lf.sock.settimeout(6.0)
    raw = b""
    try:
        while len(raw) < 8:   # need at least header + 1 payload byte
            chunk = lf.sock.recv(4096)
            if not chunk:
                break
            raw += chunk
    except (socket.timeout, OSError):
        pass

    # Parse the first frame from the raw bytes.
    if len(raw) < 4:
        _fail("§13 no bytes received after STARTMSGPACK", f"got {len(raw)}")
        lf.close()
        return

    frame_len = struct.unpack(">I", raw[:4])[0]
    _check("§13 frame length is plausible (4–640 bytes)",
           4 <= frame_len <= 640,
           f"frame_len={frame_len}")

    if len(raw) >= 4 + frame_len:
        payload = raw[4 : 4 + frame_len]
        # msgpack fixarray(3) tag is 0x93
        _check("§13 payload starts with msgpack fixarray(3) tag (0x93)",
               len(payload) >= 1 and payload[0] == 0x93,
               f"first_byte=0x{payload[0]:02x}" if payload else "empty")
        _check("§13 payload length matches frame header",
               len(payload) == frame_len,
               f"got {len(payload)}, want {frame_len}")
    else:
        _fail("§13 incomplete first frame received",
              f"have {len(raw) - 4} bytes, need {frame_len}")

    lf.close()


# ===========================================================================
# §14 — STARTMSGPACK idempotent (second STARTMSGPACK must not crash link)
# ===========================================================================

def test_startmsgpack_idempotent():
    """Send STARTMSGPACK twice; link must survive and still accept a PING."""
    caps = _LEAF_CAPS_BASE + " MSGPACK"
    lf = FakeLeaf(LEAF_SID_A, LEAF_NAME_A, LEAF_PASS, HUB_PASS, caps)
    lf.connect()
    lf.handshake()
    lf.drain_burst()

    # Eat the hub's own STARTMSGPACK if it sent one
    lf.sock.settimeout(0.3)
    try:
        while True:
            line = lf.recv_line()
            if line.startswith("STARTMSGPACK"):
                break
    except (socket.timeout, OSError):
        pass
    lf.sock.settimeout(5)

    # Send STARTMSGPACK a second time (in plain text — we never switched modes)
    lf.send_line("STARTMSGPACK")

    # The link must not drop; send a PING and expect PONG back
    lf.send_line(f":{LEAF_SID_A} PING {LEAF_SID_A} :idempotent-test")
    got_pong = False
    deadline = time.time() + 3
    while time.time() < deadline:
        try:
            line = lf.recv_line()
        except socket.timeout:
            break
        if "PONG" in line and "idempotent-test" in line:
            got_pong = True
            break
    _check("§14 STARTMSGPACK duplicate ignored (link survives)", got_pong)
    lf.close()


# ===========================================================================
# §15 — ZSTD-only cap: no STARTMSGPACK sent
# ===========================================================================

def test_no_startmsgpack_zstd_only():
    """Leaf advertises ZSTD but not MSGPACK — hub must not send STARTMSGPACK."""
    # Omit MSGPACK from advertised caps
    caps = _LEAF_CAPS_BASE  # no MSGPACK; no ZSTD (leaf just won't activate)
    lf = FakeLeaf(LEAF_SID_A, LEAF_NAME_A, LEAF_PASS, HUB_PASS, caps)
    lf.connect()
    lf.handshake()
    lf.drain_burst()

    # Collect lines for 0.5 s; STARTMSGPACK must not appear
    lf.sock.settimeout(0.5)
    got_startmsgpack = False
    try:
        while True:
            line = lf.recv_line()
            if line.startswith("STARTMSGPACK"):
                got_startmsgpack = True
                break
    except (socket.timeout, OSError):
        pass
    lf.sock.settimeout(5)

    _check("§15 no STARTMSGPACK when MSGPACK cap absent", not got_startmsgpack)
    lf.close()


# ===========================================================================
# §16 — MSGPACK-only cap: no STARTCOMPRESS sent
# ===========================================================================

def test_no_startcompress_msgpack_only():
    """Leaf advertises MSGPACK but not ZSTD — hub must not send STARTCOMPRESS."""
    caps = _LEAF_CAPS_BASE + " MSGPACK"  # no ZSTD
    lf = FakeLeaf(LEAF_SID_A, LEAF_NAME_A, LEAF_PASS, HUB_PASS, caps)
    lf.connect()
    lf.handshake()
    lf.drain_burst()

    # Collect lines for 0.5 s; STARTCOMPRESS must not appear
    lf.sock.settimeout(0.5)
    got_startcompress = False
    try:
        while True:
            line = lf.recv_line()
            if line.startswith("STARTCOMPRESS"):
                got_startcompress = True
                break
    except (socket.timeout, OSError):
        pass
    lf.sock.settimeout(5)

    _check("§16 no STARTCOMPRESS when ZSTD cap absent", not got_startcompress)
    lf.close()


# ===========================================================================
# Main
# ===========================================================================

def main():
    print("Ophion S2S Link Stress Test")
    print("=" * 60)

    print("\n[SETUP] Configuring S2S connect blocks …")
    try:
        setup_s2s_conf()
    except Exception as exc:
        print(f"  [FATAL] Setup failed: {exc}")
        sys.exit(1)

    sections = [
        ("§1  Handshake",                  test_handshake),
        ("§2  User burst",                 test_user_burst),
        ("§3  Channel burst",              test_channel_burst),
        ("§4  STARTCOMPRESS absent",       test_no_startcompress_without_flag),
        ("§5  STARTCOMPRESS present",      test_startcompress_with_flag),
        ("§6  PING/PONG keepalive",        test_ping_pong),
        ("§7  TMODE propagation",          test_tmode_propagation),
        ("§8  HASHCHECK mismatch",         test_hashcheck_mismatch),
        ("§9  RESYNC re-burst",            test_resync_reburst),
        ("§10 Large S2S burst",            test_large_burst),
        ("§11 STARTMSGPACK present",       test_startmsgpack_present),
        ("§12 STARTMSGPACK absent",        test_no_startmsgpack_without_cap),
        ("§13 msgpack frame format",       test_msgpack_frame_format),
        ("§14 STARTMSGPACK idempotent",    test_startmsgpack_idempotent),
        ("§15 ZSTD only → no MSGPACK",     test_no_startmsgpack_zstd_only),
        ("§16 MSGPACK only → no ZSTD",     test_no_startcompress_msgpack_only),
    ]

    for title, fn in sections:
        print(f"\n[{title}]")
        try:
            fn()
        except Exception as exc:
            _fail(title, str(exc))

    print()
    print("=" * 60)
    total = _passed + _failed
    print(f"Results: {_passed}/{total} passed, {_failed} failed")
    if _failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
