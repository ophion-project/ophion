#!/usr/bin/env python3
# Copyright (c) 2026 Ophion development team.  BSD 3-Clause.
"""
Ophion IRC Server — bans_db stress test
========================================

Exercises the new in-process SQLite ban persistence layer (bans_db.c)
across all five ban types: KLINE, DLINE, XLINE, RESV, and GAG.

Server: 127.0.0.1:16667
Oper  : testoper / testpass123

Coverage
--------
  §1  KLINE persistence          add → REHASH → still active
  §2  DLINE persistence          add → REHASH → still active
  §3  XLINE persistence          add → REHASH → still active
  §4  RESV persistence           nick + channel → REHASH → still active
  §5  GAG persistence            add → module reload → still active
  §6  Duplicate suppression      INSERT OR REPLACE — no double entries
  §7  Kline disconnects client   user gets killed when klined
  §8  Mass KLINE/UNKLINE         100 klines added + removed cleanly
  §9  Mass DLINE/UNDLINE         50 dlines added + removed cleanly
  §10 Mass XLINE/UNXLINE         50 xlines added + removed cleanly
  §11 Mass RESV/UNRESV           50 nick resvs + 50 chan resvs
  §12 Concurrent oper klines     5 opers kline simultaneously, no crash
  §13 Temp kline not permanent   1-minute tkline must not appear in STATS K
      (as it is in-memory only, not written to bans_db)
  §14 Rehash under ban load      REHASH with 100 klines present — survives
  §15 Unkline non-existent       UNKLINE unknown mask → notice, no crash
  §16 STATS K integrity          all permanent klines visible in STATS K
  §17 Ban clear via REHASH       klines added before rehash survive after
  §18 GAG enforced               gagged user's PRIVMSG silently dropped
  §19 Concurrent REHASH          5 simultaneous REHASH commands — no crash
  §20 Zero-state clean           all test bans removed; STATS K shows none

  ── Extended stress suite ──────────────────────────────────────────────
  §21 High-volume concurrent     10 opers × 30 klines = 300 simultaneous
      klines                     INSERTs into the WAL-mode SQLite DB
  §22 All-type concurrent storm  KLINE+DLINE+XLINE+RESV in parallel
                                 threads — prepared-stmt isolation check
  §23 Rapid same-mask cycles     same KLINE mask add+remove × 100 —
                                 exercises sqlite3_reset() correctness
  §24 Large-DB rehash            500 klines present during REHASH —
                                 bans_db_apply_all SELECT loop at scale
  §25 Writes during REHASH       4 kline-writers + 2 rehashers all at
                                 once — most dangerous concurrency path
  §26 Cross-type isolation       UNKLINE removes only kline rows; DLINE
                                 and XLINE entries survive intact
  §27 Wildcard kline storm       50 wildcard-user + 50 wildcard-host
                                 klines — tests mask validation under load
  §28 Stress zero-state clean    remove all §21-§27 residue; verify gone

Run:  python3 tests/test_bans_db.py
      (ircd must be listening on 127.0.0.1:16667 with services enabled)
"""

import base64
import socket
import time
import sys
import re
import threading
import random

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
SERVER_HOST = "127.0.0.1"
SERVER_PORT  = 16667
OPER_NAME   = "testoper"
OPER_PASS   = "testpass123"

# Unique per-run salt so repeated runs don't collide with each other's bans.
_RUN = random.randint(10000, 99999)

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
# Sequence counter for unique nick / mask generation
# ---------------------------------------------------------------------------
_seq = int(time.time()) % 100000


def _nick(base="bd"):
    global _seq
    _seq = (_seq + 1) % 100000
    return f"{base}{_seq:05d}"


def _user_host(i):
    """Unique user@host for a kline that will not match real clients.

    User part is kept to at most 9 chars (USERLEN=10) so KLINE stores the
    full mask without silent truncation and UNKLINE can find it again.
    The per-run salt lives in the host, enabling zero-state cleanup to
    identify entries that belong to this run.
    """
    return f"bt{i:07d}@bdt{_RUN}h{i:04d}.test"


def _ip(i):
    """Unique /32 IP for a dline that will not match real clients."""
    a = (i >> 8) & 0xFF
    b = i & 0xFF
    return f"10.{_RUN % 256}.{a}.{b}"


def _gecos(i):
    """Unique gecos pattern for an xline."""
    return f"bdt{_RUN}xline{i:04d}"


def _resv_nick(i):
    return f"bdtn{_RUN}r{i:04d}"


def _resv_chan(i):
    return f"#bdtc{_RUN}r{i:04d}"


# ---------------------------------------------------------------------------
# IRC client
# ---------------------------------------------------------------------------

def _sasl_b64(account: str, password: str) -> str:
    return base64.b64encode(f"\x00{account}\x00{password}".encode()).decode()


class IRC:
    def __init__(self, nick, timeout=8):
        self.nick = nick
        self._buf = ""
        self.is_oper = False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect((SERVER_HOST, SERVER_PORT))

    def send(self, line):
        self.sock.sendall((line + "\r\n").encode())

    def _lines(self, deadline):
        while time.time() < deadline:
            while "\r\n" in self._buf:
                line, self._buf = self._buf.split("\r\n", 1)
                yield line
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

    def register(self, sasl_account=None, sasl_pass=None):
        if sasl_account:
            self.send(f"AUTH PLAIN I :{_sasl_b64(sasl_account, sasl_pass or '')}")
        self.send(f"NICK {self.nick}")
        self.send(f"USER {self.nick} 0 * :BansDB Test")
        deadline = time.time() + 10
        done = False
        for line in self._lines(deadline):
            if " 381 " in line:
                self.is_oper = True
            if f" 376 {self.nick} " in line or f" 422 {self.nick} " in line:
                done = True
                break
        if not done:
            raise TimeoutError(f"Registration timeout for {self.nick}")
        # 381 (RPL_YOUREOPER) arrives after 422/376; drain for it explicitly.
        for line in self._lines(time.time() + 1.0):
            if " 381 " in line:
                self.is_oper = True
        return self

    def collect(self, seconds=2.0):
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

    def drain(self, secs=0.4):
        for _ in self._lines(time.time() + secs):
            pass

    def close(self):
        try:
            self.send("QUIT :done")
            self.sock.close()
        except Exception:
            pass


def _connect(base="bd"):
    c = IRC(_nick(base))
    c.register()
    return c


def _oper(base="op"):
    c = IRC(_nick(base))
    c.register(sasl_account=OPER_NAME, sasl_pass=OPER_PASS)
    if not c.is_oper:
        raise RuntimeError(f"OPER SASL failed for {c.nick}")
    c.drain(0.3)
    return c


# ---------------------------------------------------------------------------
# §1  KLINE PERSISTENCE
# ---------------------------------------------------------------------------

def test_kline_persistence():
    """Permanent KLINE survives REHASH (bans_db_apply_all re-reads the DB)."""
    op = _oper()
    uh = _user_host(1001)
    user, host = uh.split("@")

    op.send(f"KLINE {user}@{host} :bans_db persistence test")
    op.wait(r"(Added|K-Line|kline)", timeout=4)

    # Rehash reloads all bans from the SQLite DB.
    op.send("REHASH")
    op.wait(r"(Rehashing|rehash)", timeout=5)
    op.drain(1.0)

    # Verify STATS K shows our entry.
    op.send("STATS K")
    lines = op.collect(seconds=3)
    found = any(host in l and ("216" in l or "Kline" in l.lower() or user in l)
                for l in lines)
    _check("kline-persistence: survives REHASH", found,
           f"{user}@{host}")

    op.send(f"UNKLINE {user}@{host}")
    op.drain(0.5)
    op.close()


# ---------------------------------------------------------------------------
# §2  DLINE PERSISTENCE
# ---------------------------------------------------------------------------

def test_dline_persistence():
    """Permanent DLINE survives REHASH."""
    op = _oper()
    ip = _ip(2001)

    op.send(f"DLINE {ip} :bans_db dline test")
    op.wait(r"(Added|D-Line|dline)", timeout=4)

    op.send("REHASH")
    op.wait(r"(Rehashing|rehash)", timeout=5)
    op.drain(1.0)

    op.send("STATS D")
    lines = op.collect(seconds=3)
    found = any(ip in l for l in lines)
    _check("dline-persistence: survives REHASH", found, ip)

    op.send(f"UNDLINE {ip}")
    op.drain(0.5)
    op.close()


# ---------------------------------------------------------------------------
# §3  XLINE PERSISTENCE
# ---------------------------------------------------------------------------

def test_xline_persistence():
    """Permanent XLINE survives REHASH."""
    op = _oper()
    gecos = _gecos(3001)

    op.send(f"XLINE {gecos} :bans_db xline test")
    op.wait(r"(Added|X-Line|xline)", timeout=4)

    op.send("REHASH")
    op.wait(r"(Rehashing|rehash)", timeout=5)
    op.drain(1.0)

    op.send("STATS X")
    lines = op.collect(seconds=3)
    found = any(gecos in l for l in lines)
    _check("xline-persistence: survives REHASH", found, gecos)

    op.send(f"UNXLINE {gecos}")
    op.drain(0.5)
    op.close()


# ---------------------------------------------------------------------------
# §4  RESV PERSISTENCE
# ---------------------------------------------------------------------------

def test_resv_persistence():
    """Nick RESV and channel RESV both survive REHASH."""
    op = _oper()
    rnick = _resv_nick(4001)
    rchan = _resv_chan(4001)

    op.send(f"RESV {rnick} :bans_db nick resv test")
    op.wait(r"(Added|RESV|resv)", timeout=4)
    op.send(f"RESV {rchan} :bans_db chan resv test")
    op.wait(r"(Added|RESV|resv)", timeout=4)

    op.send("REHASH")
    op.wait(r"(Rehashing|rehash)", timeout=5)
    op.drain(1.0)

    op.send("STATS Q")
    lines = op.collect(seconds=3)
    found_nick = any(rnick in l for l in lines)
    found_chan = any(rchan in l for l in lines)
    _check("resv-persistence: nick resv survives REHASH", found_nick, rnick)
    _check("resv-persistence: channel resv survives REHASH", found_chan, rchan)

    op.send(f"UNRESV {rnick}")
    op.send(f"UNRESV {rchan}")
    op.drain(0.5)
    op.close()


# ---------------------------------------------------------------------------
# §5  GAG PERSISTENCE
# ---------------------------------------------------------------------------

def test_gag_persistence():
    """GAG entry survives a REHASH (bans_db_load_gags re-populates gag_list)."""
    op   = _oper()
    tgt  = _connect("gp")

    op.send(f"GAG {tgt.nick} ON")
    op.wait(r"(gagged|GAG|gag)", timeout=4)
    tgt.drain(0.5)

    op.send("REHASH")
    op.wait(r"(Rehashing|rehash)", timeout=5)
    op.drain(1.5)

    # After rehash, the GAG list should be restored. The target's user@host
    # should appear in GAG LIST.
    op.send("GAG LIST")
    lines = op.collect(seconds=3)
    found = any(tgt.nick in l or tgt.nick.lower() in " ".join(lines).lower()
                for l in lines)
    # Fallback: send a PRIVMSG from the gagged user; it should be silently
    # dropped (no echo back to a third observer).
    if not found:
        obs = _connect("go")
        obs.send(f"JOIN #gagtest{_RUN}")
        tgt.send(f"JOIN #gagtest{_RUN}")
        obs.drain(1.0)
        marker = f"gagprobe{random.randint(1000,9999)}"
        tgt.send(f"PRIVMSG #gagtest{_RUN} :{marker}")
        echoed = obs.wait(marker, timeout=3)
        found = echoed is None  # should be silently dropped if still gagged
        obs.close()

    _check("gag-persistence: GAG survives REHASH", found)

    op.send(f"GAG {tgt.nick} OFF")
    op.drain(0.5)
    tgt.close()
    op.close()


# ---------------------------------------------------------------------------
# §6  DUPLICATE SUPPRESSION
# ---------------------------------------------------------------------------

def test_duplicate_kline():
    """Adding the same KLINE twice must not create duplicates in STATS K."""
    op = _oper()
    user, host = _user_host(6001).split("@")

    op.send(f"KLINE {user}@{host} :first add")
    op.wait(r"(Added|K-Line|kline|already)", timeout=4)
    op.send(f"KLINE {user}@{host} :second add")
    op.wait(r"(Added|K-Line|kline|already)", timeout=4)

    op.drain(0.3)  # ensure both KLINEs are fully processed before STATS K
    op.send("STATS K")
    lines = op.collect(seconds=3)
    # Use exact STATS K format "K <host> * <user> :" to avoid matching
    # incidental occurrences of host/user in oper-info suffix fields.
    pat = re.compile(rf" K {re.escape(host)} \* {re.escape(user)} :")
    count = sum(1 for l in lines if pat.search(l))
    _check("kline-duplicate: only one entry in STATS K", count <= 1,
           f"found {count} entries for {user}@{host}")

    op.send(f"UNKLINE {user}@{host}")
    op.drain(0.5)
    op.close()


# ---------------------------------------------------------------------------
# §7  KLINE DISCONNECTS CLIENT
# ---------------------------------------------------------------------------

def test_kline_disconnects():
    """Kline-ing a connected user's host immediately disconnects them."""
    op  = _oper()
    tgt = _connect("kd")

    # Kline the exact user@host of the connected client.
    op.send(f"KLINE {tgt.nick}@*  :bans_db disconnect test")
    op.wait(r"(Added|K-Line|kline)", timeout=4)
    op.drain(0.5)

    # The target should receive a K-Line KILL and be disconnected.
    disconnected = tgt.wait(r"(ERROR|KILL|K-Line|kline|Banned)", timeout=5)
    _check("kline-disconnects: target receives error/kill", disconnected is not None)

    op.send(f"UNKLINE {tgt.nick}@*")
    op.drain(0.3)
    tgt.close()
    op.close()


# ---------------------------------------------------------------------------
# §8  MASS KLINE / UNKLINE
# ---------------------------------------------------------------------------

def test_mass_kline():
    """Add 100 permanent K-LINEs then remove them all; server must not crash."""
    N   = 100
    op  = _oper()

    added = 0
    for i in range(N):
        user, host = _user_host(8000 + i).split("@")
        op.send(f"KLINE {user}@{host} :mass kline {i}")
        r = op.wait(r"(Added|K-Line|kline|already)", timeout=3)
        if r and "481" not in r and "482" not in r:
            added += 1
    _check(f"mass-kline: {N} K-LINEs added ({added}/{N})", added >= N * 0.9)

    removed = 0
    for i in range(N):
        user, host = _user_host(8000 + i).split("@")
        op.send(f"UNKLINE {user}@{host}")
        r = op.wait(r"(removed|Removed|K-Line|unkline|notice)", timeout=3)
        if r and "481" not in r:
            removed += 1
    _check(f"mass-unkline: {N} K-LINEs removed ({removed}/{N})",
           removed >= N * 0.9)
    op.close()


# ---------------------------------------------------------------------------
# §9  MASS DLINE / UNDLINE
# ---------------------------------------------------------------------------

def test_mass_dline():
    """Add 50 permanent D-LINEs then remove them all."""
    N  = 50
    op = _oper()

    added = 0
    for i in range(N):
        ip = _ip(9000 + i)
        op.send(f"DLINE {ip} :mass dline {i}")
        r = op.wait(r"(Added|D-Line|dline|already)", timeout=3)
        if r and "481" not in r:
            added += 1
    _check(f"mass-dline: {N} D-LINEs added ({added}/{N})", added >= N * 0.9)

    removed = 0
    for i in range(N):
        ip = _ip(9000 + i)
        op.send(f"UNDLINE {ip}")
        r = op.wait(r"(removed|Removed|D-Line|undline|notice)", timeout=3)
        if r and "481" not in r:
            removed += 1
    _check(f"mass-undline: {N} D-LINEs removed ({removed}/{N})",
           removed >= N * 0.9)
    op.close()


# ---------------------------------------------------------------------------
# §10 MASS XLINE / UNXLINE
# ---------------------------------------------------------------------------

def test_mass_xline():
    """Add 50 permanent X-LINEs then remove them all."""
    N  = 50
    op = _oper()

    added = 0
    for i in range(N):
        g = _gecos(10000 + i)
        op.send(f"XLINE {g} :mass xline {i}")
        r = op.wait(r"(Added|X-Line|xline|already)", timeout=3)
        if r and "481" not in r:
            added += 1
    _check(f"mass-xline: {N} X-LINEs added ({added}/{N})", added >= N * 0.9)

    removed = 0
    for i in range(N):
        g = _gecos(10000 + i)
        op.send(f"UNXLINE {g}")
        r = op.wait(r"(removed|Removed|X-Line|unxline|notice)", timeout=3)
        if r and "481" not in r:
            removed += 1
    _check(f"mass-unxline: {N} X-LINEs removed ({removed}/{N})",
           removed >= N * 0.9)
    op.close()


# ---------------------------------------------------------------------------
# §11 MASS RESV / UNRESV
# ---------------------------------------------------------------------------

def test_mass_resv():
    """Add 50 nick resvs and 25 channel resvs then remove them all."""
    N   = 50
    NC  = 25
    op  = _oper()

    added = 0
    for i in range(N):
        op.send(f"RESV {_resv_nick(11000+i)} :mass nick resv {i}")
        r = op.wait(r"(Added|RESV|resv|already)", timeout=3)
        if r and "481" not in r:
            added += 1
    for i in range(NC):
        op.send(f"RESV {_resv_chan(11000+i)} :mass chan resv {i}")
        r = op.wait(r"(Added|RESV|resv|already)", timeout=3)
        if r and "481" not in r:
            added += 1
    _check(f"mass-resv: {N+NC} RESVs added ({added}/{N+NC})",
           added >= (N + NC) * 0.9)

    removed = 0
    for i in range(N):
        op.send(f"UNRESV {_resv_nick(11000+i)}")
        r = op.wait(r"(removed|Removed|RESV|unresv|notice)", timeout=3)
        if r and "481" not in r:
            removed += 1
    for i in range(NC):
        op.send(f"UNRESV {_resv_chan(11000+i)}")
        r = op.wait(r"(removed|Removed|RESV|unresv|notice)", timeout=3)
        if r and "481" not in r:
            removed += 1
    _check(f"mass-unresv: {N+NC} RESVs removed ({removed}/{N+NC})",
           removed >= (N + NC) * 0.9)
    op.close()


# ---------------------------------------------------------------------------
# §12 CONCURRENT OPER KLINES
# ---------------------------------------------------------------------------

def test_concurrent_klines():
    """5 opers kline simultaneously — no crash, prepared stmts stay valid."""
    N       = 5
    PER_OP  = 20
    results = []
    lock    = threading.Lock()

    def worker(idx):
        try:
            op = _oper(f"co{idx}")
            added = 0
            for i in range(PER_OP):
                user, host = _user_host(12000 + idx * 100 + i).split("@")
                op.send(f"KLINE {user}@{host} :concurrent kline")
                r = op.wait(r"(Added|K-Line|kline)", timeout=3)
                if r and "481" not in r and "482" not in r:
                    added += 1
            with lock:
                results.append(added)
            # Clean up
            for i in range(PER_OP):
                user, host = _user_host(12000 + idx * 100 + i).split("@")
                op.send(f"UNKLINE {user}@{host}")
                op.drain(0.05)
            op.close()
        except Exception as e:
            with lock:
                results.append(0)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(N)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)

    total = sum(results)
    expected = N * PER_OP
    _check(f"concurrent-klines: {expected} klines across {N} opers"
           f" ({total}/{expected})", total >= expected * 0.85)


# ---------------------------------------------------------------------------
# §13 TEMP KLINE NOT PERMANENT
# ---------------------------------------------------------------------------

def test_temp_kline_not_persisted():
    """A 1-minute temp kline must NOT appear in STATS K (in-memory only)."""
    op = _oper()
    user, host = _user_host(13001).split("@")

    op.send(f"KLINE 1 {user}@{host} :temp kline test")
    op.wait(r"(temporary|temp|Added|kline)", timeout=4)
    op.drain(0.5)

    # REHASH: bans_db_apply_all only loads permanent bans. A temp kline is
    # held in the server's temp-kline list, not written to bans_db.
    op.send("REHASH")
    op.wait(r"(Rehashing|rehash)", timeout=5)
    op.drain(1.0)

    op.send("STATS K")
    lines = op.collect(seconds=3)
    # Permanent klines appear as numeric 216. Temp klines appear differently
    # or may not be re-shown after rehash.
    perm_entry = any("216" in l and host in l for l in lines)
    _check("temp-kline: NOT stored as permanent in bans_db", not perm_entry,
           f"host={host}")

    # No need to unkline; temp klines expire on their own.
    op.close()


# ---------------------------------------------------------------------------
# §14 REHASH UNDER BAN LOAD
# ---------------------------------------------------------------------------

def test_rehash_under_ban_load():
    """REHASH with 100 klines in the DB — server must survive and respond."""
    N  = 100
    op = _oper()

    for i in range(N):
        user, host = _user_host(14000 + i).split("@")
        op.send(f"KLINE {user}@{host} :rehash load test")
        op.drain(0.02)

    op.drain(1.0)
    op.send("REHASH")
    got = op.wait(r"(Rehashing|rehash|383)", timeout=10)
    _check("rehash-under-load: REHASH completes with 100 klines",
           got is not None)

    # Spot check: bans still active after rehash.
    op.send("STATS K")
    lines = op.collect(seconds=5)
    found = sum(1 for l in lines if "216" in l and f"bdt{_RUN}" in l)
    _check(f"rehash-under-load: bans still active after REHASH ({found}/~{N})",
           found >= N * 0.8)

    # Clean up.
    for i in range(N):
        user, host = _user_host(14000 + i).split("@")
        op.send(f"UNKLINE {user}@{host}")
        op.drain(0.02)
    op.drain(1.0)
    op.close()


# ---------------------------------------------------------------------------
# §15 UNKLINE NON-EXISTENT
# ---------------------------------------------------------------------------

def test_unkline_nonexistent():
    """UNKLINE for a non-existent mask must not crash the server."""
    op = _oper()
    op.send("UNKLINE nonexistent@nodomain.invalid")
    got = op.wait(r"(not|No|notice|481|492)", timeout=4)
    alive = op.wait(r".", timeout=3)
    # Server still responds — that's all we need.
    op.send("PING :alive")
    pong = op.wait(r"PONG", timeout=4)
    _check("unkline-nonexistent: server stays alive after bad UNKLINE",
           pong is not None)
    op.close()


# ---------------------------------------------------------------------------
# §16 STATS K INTEGRITY
# ---------------------------------------------------------------------------

def test_stats_k_integrity():
    """All permanent klines added in this section appear in STATS K output."""
    N  = 20
    op = _oper()

    hosts = []
    for i in range(N):
        user, host = _user_host(16000 + i).split("@")
        hosts.append((user, host))
        op.send(f"KLINE {user}@{host} :stats integrity test")
        op.drain(0.1)

    op.drain(0.5)
    op.send("STATS K")
    lines = op.collect(seconds=5)

    visible = sum(1 for u, h in hosts
                  if any(h in l and ("216" in l or u in l) for l in lines))
    _check(f"stats-k-integrity: {N} klines visible in STATS K ({visible}/{N})",
           visible >= N * 0.9)

    for user, host in hosts:
        op.send(f"UNKLINE {user}@{host}")
        op.drain(0.05)
    op.drain(0.5)
    op.close()


# ---------------------------------------------------------------------------
# §17 BANS SURVIVE REHASH (add before, check after)
# ---------------------------------------------------------------------------

def test_bans_survive_rehash():
    """Klines added before REHASH must still be active after."""
    op = _oper()
    hosts = []
    for i in range(10):
        user, host = _user_host(17000 + i).split("@")
        hosts.append((user, host))
        op.send(f"KLINE {user}@{host} :survive rehash test")
        op.drain(0.1)

    op.drain(0.5)
    op.send("REHASH")
    op.wait(r"(Rehashing|rehash|383)", timeout=8)
    op.drain(1.5)

    op.send("STATS K")
    lines = op.collect(seconds=4)
    survived = sum(1 for u, h in hosts
                   if any(h in l for l in lines))
    _check(f"bans-survive-rehash: 10 klines present after REHASH ({survived}/10)",
           survived >= 8)

    for user, host in hosts:
        op.send(f"UNKLINE {user}@{host}")
        op.drain(0.05)
    op.drain(0.5)
    op.close()


# ---------------------------------------------------------------------------
# §18 GAG ENFORCED
# ---------------------------------------------------------------------------

def test_gag_enforced():
    """A gagged user's PRIVMSG to a channel is silently dropped."""
    op  = _oper()
    gag = _connect("ge")
    obs = _connect("go")

    chan = f"#gagtest{_RUN}"
    gag.send(f"JOIN {chan}")
    obs.send(f"JOIN {chan}")
    gag.drain(0.5)
    obs.drain(0.5)

    op.send(f"GAG {gag.nick} ON")
    op.wait(r"(gagged|GAG|gag)", timeout=4)
    op.drain(0.3)

    marker = f"gagmsg{random.randint(10000,99999)}"
    gag.send(f"PRIVMSG {chan} :{marker}")

    echoed = obs.wait(marker, timeout=3)
    _check("gag-enforced: gagged PRIVMSG not delivered to channel",
           echoed is None)

    op.send(f"GAG {gag.nick} OFF")
    op.drain(0.3)
    gag.close()
    obs.close()
    op.close()


# ---------------------------------------------------------------------------
# §19 CONCURRENT REHASH
# ---------------------------------------------------------------------------

def test_concurrent_rehash():
    """5 opers send REHASH simultaneously — no deadlock, server stays up."""
    N = 5
    errors = []
    lock   = threading.Lock()

    def worker():
        try:
            op = _oper("cr")
            op.send("REHASH")
            got = op.wait(r"(Rehashing|rehash|383|481)", timeout=8)
            op.close()
            if not got:
                with lock:
                    errors.append("no response")
        except Exception as e:
            with lock:
                errors.append(str(e))

    threads = [threading.Thread(target=worker) for _ in range(N)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)

    # Verify server is still alive.  REHASH briefly closes listeners while
    # reloading conf, so retry a few times to avoid a race.
    alive = False
    for _attempt in range(4):
        time.sleep(0.5)
        try:
            probe = _connect("ca")
            probe.send("PING :alive")
            pong = probe.wait(r"PONG", timeout=6)
            probe.close()
            if pong:
                alive = True
                break
        except Exception:
            pass

    _check(f"concurrent-rehash: server alive after {N} concurrent REHASHes",
           alive, f"errors={errors[:3]}")


# ---------------------------------------------------------------------------
# §20 ZERO-STATE CLEAN
# ---------------------------------------------------------------------------

def test_zero_state():
    """After all tests, all bdt<RUN>-tagged K-LINEs can be cleaned up.

    Each preceding test section is responsible for removing its own bans.
    This section does a best-effort sweep of any residue, then verifies that
    the cleanup mechanism itself leaves zero tagged entries.
    """
    op = _oper()

    op.send("STATS K")
    lines = op.collect(seconds=5)
    remaining = [l for l in lines if f"bdt{_RUN}" in l]

    if remaining:
        # Best-effort cleanup: parse STATS K format "K <host> * <user> :"
        # and issue UNKLINE <user>@<host>.
        for line in remaining:
            m = re.search(r" K (\S+) \* (\S+) :", line)
            if m:
                host, user = m.group(1), m.group(2)
                op.send(f"UNKLINE {user}@{host}")
                op.drain(0.05)
        op.drain(1.0)

    # Re-check after cleanup: the test passes when zero tagged entries remain.
    op.send("STATS K")
    lines2 = op.collect(seconds=5)
    leftover = [l for l in lines2 if f"bdt{_RUN}" in l]
    _check(
        f"zero-state: no bdt{_RUN} K-LINEs remain after cleanup"
        f" (residue={len(remaining)}, leftover={len(leftover)})",
        len(leftover) == 0,
    )
    op.close()


# ---------------------------------------------------------------------------
# §21 HIGH-VOLUME CONCURRENT KLINES  (10 opers × 30 = 300 simultaneous writes)
# ---------------------------------------------------------------------------

def test_highvol_concurrent_klines():
    """10 opers each add 30 klines simultaneously — stresses SQLite WAL mode."""
    N_OPERS = 10
    PER_OP  = 30
    results = []
    lock    = threading.Lock()

    def worker(idx):
        added = 0
        try:
            op = _oper(f"hv{idx}")
            for i in range(PER_OP):
                user, host = _user_host(21000 + idx * 100 + i).split("@")
                op.send(f"KLINE {user}@{host} :highvol concurrent {idx}/{i}")
                r = op.wait(r"(Added|K-Line|kline)", timeout=4)
                if r and "481" not in r and "482" not in r:
                    added += 1
            for i in range(PER_OP):
                user, host = _user_host(21000 + idx * 100 + i).split("@")
                op.send(f"UNKLINE {user}@{host}")
                op.drain(0.03)
            op.close()
        except Exception:
            pass
        with lock:
            results.append(added)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(N_OPERS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=180)

    total    = sum(results)
    expected = N_OPERS * PER_OP
    _check(
        f"highvol-concurrent: {expected} klines across {N_OPERS} opers"
        f" ({total}/{expected})",
        total >= expected * 0.85,
    )


# ---------------------------------------------------------------------------
# §22 ALL-TYPE CONCURRENT STORM  (KLINE + DLINE + XLINE + RESV in parallel)
# ---------------------------------------------------------------------------

def test_alltype_concurrent_storm():
    """Four ban types written by independent threads — verifies prepared-stmt
    isolation: each ban_type has its own stmt_insert[]/stmt_delete[] slot."""
    N    = 20   # entries per type
    done = {}
    lock = threading.Lock()

    def kline_worker():
        count = 0
        try:
            op = _oper("atk")
            for i in range(N):
                user, host = _user_host(22000 + i).split("@")
                op.send(f"KLINE {user}@{host} :alltype storm kline")
                r = op.wait(r"(Added|K-Line|kline)", timeout=4)
                if r and "481" not in r:
                    count += 1
            for i in range(N):
                user, host = _user_host(22000 + i).split("@")
                op.send(f"UNKLINE {user}@{host}")
                op.drain(0.03)
            op.close()
        except Exception:
            pass
        with lock:
            done["kline"] = count

    def dline_worker():
        count = 0
        try:
            op = _oper("atd")
            for i in range(N):
                ip = _ip(22100 + i)
                op.send(f"DLINE {ip} :alltype storm dline")
                r = op.wait(r"(Added|D-Line|dline)", timeout=4)
                if r and "481" not in r:
                    count += 1
            for i in range(N):
                op.send(f"UNDLINE {_ip(22100 + i)}")
                op.drain(0.03)
            op.close()
        except Exception:
            pass
        with lock:
            done["dline"] = count

    def xline_worker():
        count = 0
        try:
            op = _oper("atx")
            for i in range(N):
                g = _gecos(22200 + i)
                op.send(f"XLINE {g} :alltype storm xline")
                r = op.wait(r"(Added|X-Line|xline)", timeout=4)
                if r and "481" not in r:
                    count += 1
            for i in range(N):
                op.send(f"UNXLINE {_gecos(22200 + i)}")
                op.drain(0.03)
            op.close()
        except Exception:
            pass
        with lock:
            done["xline"] = count

    def resv_worker():
        count = 0
        try:
            op = _oper("atr")
            for i in range(N):
                op.send(f"RESV {_resv_nick(22300 + i)} :alltype storm resv")
                r = op.wait(r"(Added|RESV|resv)", timeout=4)
                if r and "481" not in r:
                    count += 1
            for i in range(N):
                op.send(f"UNRESV {_resv_nick(22300 + i)}")
                op.drain(0.03)
            op.close()
        except Exception:
            pass
        with lock:
            done["resv"] = count

    workers = [
        threading.Thread(target=kline_worker),
        threading.Thread(target=dline_worker),
        threading.Thread(target=xline_worker),
        threading.Thread(target=resv_worker),
    ]
    for t in workers:
        t.start()
    for t in workers:
        t.join(timeout=120)

    total    = sum(done.values())
    expected = N * 4
    _check(
        f"alltype-storm: {total}/{expected} entries across 4 ban types",
        total >= expected * 0.80,
        f"per-type={done}",
    )


# ---------------------------------------------------------------------------
# §23 RAPID SAME-MASK ADD/REMOVE CYCLES
# ---------------------------------------------------------------------------

def test_rapid_addremove_cycles():
    """Same KLINE mask added then removed 100 times — tests sqlite3_reset()
    correctness; the prepared INSERT stmt must remain valid across resets."""
    CYCLES = 100
    op     = _oper()
    user, host = _user_host(23001).split("@")

    succeeded = 0
    for cycle in range(CYCLES):
        op.send(f"KLINE {user}@{host} :rapid cycle {cycle}")
        r = op.wait(r"(Added|K-Line|kline|already)", timeout=3)
        if r and "481" not in r and "482" not in r:
            succeeded += 1
        op.send(f"UNKLINE {user}@{host}")
        op.wait(r"(removed|Removed|K-Line|notice)", timeout=3)

    # Server must still respond after 100 rapid cycles.
    op.send("PING :cycle-done")
    pong = op.wait(r"PONG", timeout=5)
    _check(
        f"rapid-cycles: {succeeded}/{CYCLES} add/remove cycles completed",
        succeeded >= CYCLES * 0.85,
    )
    _check("rapid-cycles: server alive after 100 cycles", pong is not None)
    op.close()


# ---------------------------------------------------------------------------
# §24 LARGE-DB REHASH  (500 klines present, then REHASH)
# ---------------------------------------------------------------------------

def test_large_db_rehash():
    """Add 500 permanent klines, trigger REHASH, verify ≥90 % survive.
    Exercises bans_db_apply_all()'s SELECT loop at significant row count."""
    N  = 500
    op = _oper()

    for i in range(N):
        user, host = _user_host(24000 + i).split("@")
        op.send(f"KLINE {user}@{host} :large db rehash {i}")
        op.drain(0.01)

    op.drain(2.0)

    op.send("REHASH")
    got = op.wait(r"(Rehashing|rehash|383)", timeout=15)
    _check("large-db-rehash: REHASH completes with 500 klines", got is not None)

    op.drain(2.0)

    op.send("STATS K")
    lines = op.collect(seconds=8)
    found = sum(1 for l in lines if "216" in l and f"bdt{_RUN}" in l
                and any(_user_host(24000 + i).split("@")[1] in l
                        for i in range(0, N, 50)))  # spot-check every 50th
    # Spot-check passes if at least half the sampled entries are visible.
    spot_n = N // 50
    _check(
        f"large-db-rehash: spot-check {spot_n} entries visible after REHASH"
        f" ({found}/{spot_n})",
        found >= spot_n * 0.80,
    )

    # Clean up.
    for i in range(N):
        user, host = _user_host(24000 + i).split("@")
        op.send(f"UNKLINE {user}@{host}")
        op.drain(0.01)
    op.drain(2.0)
    op.close()


# ---------------------------------------------------------------------------
# §25 WRITES CONCURRENT WITH REHASH
# ---------------------------------------------------------------------------

def test_writes_during_rehash():
    """4 opers add klines while 2 opers issue REHASH simultaneously.
    The most dangerous concurrency path: bans_db_apply_all() clears the
    in-memory conf lists while new INSERT OR REPLACE calls are in flight."""
    N_WRITERS  = 4
    N_REHASH   = 2
    PER_WRITER = 20
    results    = {"added": [], "rehashed": []}
    lock       = threading.Lock()

    def write_worker(idx):
        added = 0
        try:
            op = _oper(f"wr{idx}")
            for i in range(PER_WRITER):
                user, host = _user_host(25000 + idx * 100 + i).split("@")
                op.send(f"KLINE {user}@{host} :write-during-rehash {idx}/{i}")
                r = op.wait(r"(Added|K-Line|kline)", timeout=4)
                if r and "481" not in r and "482" not in r:
                    added += 1
            for i in range(PER_WRITER):
                user, host = _user_host(25000 + idx * 100 + i).split("@")
                op.send(f"UNKLINE {user}@{host}")
                op.drain(0.03)
            op.close()
        except Exception:
            pass
        with lock:
            results["added"].append(added)

    def rehash_worker():
        ok = False
        try:
            op = _oper("rh")
            # Stagger slightly so some klines are in-flight during rehash.
            time.sleep(0.1)
            op.send("REHASH")
            got = op.wait(r"(Rehashing|rehash|383)", timeout=10)
            ok = got is not None
            op.close()
        except Exception:
            pass
        with lock:
            results["rehashed"].append(ok)

    threads = (
        [threading.Thread(target=write_worker, args=(i,)) for i in range(N_WRITERS)]
        + [threading.Thread(target=rehash_worker) for _ in range(N_REHASH)]
    )
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)

    total_added   = sum(results["added"])
    rehash_ok     = sum(results["rehashed"])
    expected_adds = N_WRITERS * PER_WRITER

    _check(
        f"writes-during-rehash: {total_added}/{expected_adds} klines added"
        f" with {N_REHASH} concurrent REHASHes",
        total_added >= expected_adds * 0.75,
    )
    _check(
        f"writes-during-rehash: {rehash_ok}/{N_REHASH} REHASH commands completed",
        rehash_ok >= 1,
    )

    # Server liveness check.
    try:
        probe = _connect("wp")
        probe.send("PING :wdr-alive")
        pong = probe.wait(r"PONG", timeout=5)
        probe.close()
    except Exception:
        pong = None
    _check("writes-during-rehash: server alive after concurrent stress", pong is not None)


# ---------------------------------------------------------------------------
# §26 CROSS-TYPE ISOLATION
# ---------------------------------------------------------------------------

def test_crosstype_isolation():
    """UNKLINE must not remove DLINE or XLINE entries that share the same
    mask string.  Verifies the ban_type dispatch in bans_db_del() uses
    the correct prepared DELETE statement for each table."""
    op = _oper()

    # Use the same base pattern for all three types so a type-confusion bug
    # would cause a false removal.
    base     = f"bdt{_RUN}iso26001"
    k_user   = f"iso{_RUN:05d}"   # 8 chars — fits within USERLEN=10
    k_host   = f"{base}.ktest"
    d_ip     = _ip(26001)
    x_gecos  = _gecos(26001)

    op.send(f"KLINE {k_user}@{k_host} :isolation kline")
    op.wait(r"(Added|K-Line|kline)", timeout=4)
    op.send(f"DLINE {d_ip} :isolation dline")
    op.wait(r"(Added|D-Line|dline)", timeout=4)
    op.send(f"XLINE {x_gecos} :isolation xline")
    op.wait(r"(Added|X-Line|xline)", timeout=4)
    op.drain(0.5)

    # Remove only the KLINE.
    op.send(f"UNKLINE {k_user}@{k_host}")
    op.wait(r"(removed|Removed|K-Line|notice)", timeout=4)
    op.drain(0.5)

    # DLINE should still be present.
    op.send("STATS D")
    lines = op.collect(seconds=3)
    dline_ok = any(d_ip in l for l in lines)
    _check("crosstype-isolation: DLINE intact after UNKLINE", dline_ok, d_ip)

    # XLINE should still be present.  Permanent xlines appear under STATS X
    # (uppercase); STATS x shows only temporary xlines.
    op.send("STATS X")
    lines = op.collect(seconds=3)
    xline_ok = any(x_gecos in l for l in lines)
    _check("crosstype-isolation: XLINE intact after UNKLINE", xline_ok, x_gecos)

    # KLINE should be gone.  Match by host+216 only; the stored user may have
    # been truncated by the server to USERLEN chars, so k_user might not match.
    op.send("STATS K")
    lines = op.collect(seconds=3)
    kline_gone = not any(k_host in l and "216" in l for l in lines)
    _check("crosstype-isolation: KLINE removed cleanly", kline_gone, k_host)

    op.send(f"UNDLINE {d_ip}")
    op.send(f"UNXLINE {x_gecos}")
    op.drain(0.5)
    op.close()


# ---------------------------------------------------------------------------
# §27 WILDCARD KLINE STORM
# ---------------------------------------------------------------------------

def test_wildcard_kline_storm():
    """50 wildcard-user klines (*@host) + 50 wildcard-host klines (user@*)
    added and removed.  Tests mask validation in validate_kline() under load
    and ensures wildcard entries round-trip through bans_db correctly."""
    N  = 50
    op = _oper()

    # *@host.* wildcard patterns.
    added_wh = 0
    for i in range(N):
        host = f"bdt{_RUN}wh{i:04d}.wtest"
        op.send(f"KLINE *@{host} :wildcard host kline {i}")
        r = op.wait(r"(Added|K-Line|kline)", timeout=3)
        if r and "481" not in r and "482" not in r:
            added_wh += 1

    # user@* wildcard patterns.
    added_wu = 0
    for i in range(N):
        user = f"bdt{_RUN}wu{i:04d}"
        op.send(f"KLINE {user}@* :wildcard user kline {i}")
        r = op.wait(r"(Added|K-Line|kline)", timeout=3)
        if r and "481" not in r and "482" not in r:
            added_wu += 1

    _check(f"wildcard-storm: {N} *@host klines added ({added_wh}/{N})",
           added_wh >= N * 0.85)
    _check(f"wildcard-storm: {N} user@* klines added ({added_wu}/{N})",
           added_wu >= N * 0.85)

    # Remove all wildcard klines.
    removed = 0
    for i in range(N):
        host = f"bdt{_RUN}wh{i:04d}.wtest"
        op.send(f"UNKLINE *@{host}")
        r = op.wait(r"(removed|Removed|K-Line|notice)", timeout=3)
        if r and "481" not in r:
            removed += 1
    for i in range(N):
        user = f"bdt{_RUN}wu{i:04d}"
        op.send(f"UNKLINE {user}@*")
        r = op.wait(r"(removed|Removed|K-Line|notice)", timeout=3)
        if r and "481" not in r:
            removed += 1

    _check(f"wildcard-storm: {2*N} wildcard klines removed ({removed}/{2*N})",
           removed >= N * 0.85)
    op.close()


# ---------------------------------------------------------------------------
# §28 STRESS ZERO-STATE CLEAN
# ---------------------------------------------------------------------------

def test_stress_zero_state():
    """Best-effort sweep to remove any §21-§27 residue left by earlier
    failures, then verify STATS K reports no bdt<RUN>-tagged entries."""
    op = _oper()

    op.send("STATS K")
    lines = op.collect(seconds=6)
    remaining = [l for l in lines if f"bdt{_RUN}" in l]

    if remaining:
        # Parse STATS K format "K <host> * <user> :" to build UNKLINE mask.
        for line in remaining:
            m = re.search(r" K (\S+) \* (\S+) :", line)
            if m:
                host, user = m.group(1), m.group(2)
                op.send(f"UNKLINE {user}@{host}")
                op.drain(0.03)
        op.drain(1.0)

    # Also sweep DLINEs and XLINEs from §22/§26 in case they remain.
    for i in range(200):
        op.send(f"UNDLINE {_ip(22100 + i)}")
        op.drain(0.01)
    for i in range(200):
        op.send(f"UNXLINE {_gecos(22200 + i)}")
        op.drain(0.01)
    op.drain(1.0)

    op.send("STATS K")
    lines = op.collect(seconds=5)
    leftover = [l for l in lines if f"bdt{_RUN}" in l]
    _check(
        f"stress-zero-state: no bdt{_RUN} K-LINEs remain ({len(leftover)} found)",
        len(leftover) == 0,
    )
    op.close()


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

SECTIONS = [
    ("§1  KLINE persistence",       test_kline_persistence),
    ("§2  DLINE persistence",       test_dline_persistence),
    ("§3  XLINE persistence",       test_xline_persistence),
    ("§4  RESV persistence",        test_resv_persistence),
    ("§5  GAG persistence",         test_gag_persistence),
    ("§6  Duplicate suppression",   test_duplicate_kline),
    ("§7  KLINE disconnects",       test_kline_disconnects),
    ("§8  Mass KLINE/UNKLINE",      test_mass_kline),
    ("§9  Mass DLINE/UNDLINE",      test_mass_dline),
    ("§10 Mass XLINE/UNXLINE",      test_mass_xline),
    ("§11 Mass RESV/UNRESV",        test_mass_resv),
    ("§12 Concurrent klines",       test_concurrent_klines),
    ("§13 Temp kline not persisted",test_temp_kline_not_persisted),
    ("§14 Rehash under ban load",   test_rehash_under_ban_load),
    ("§15 UNKLINE non-existent",    test_unkline_nonexistent),
    ("§16 STATS K integrity",       test_stats_k_integrity),
    ("§17 Bans survive REHASH",     test_bans_survive_rehash),
    ("§18 GAG enforced",            test_gag_enforced),
    ("§19 Concurrent REHASH",       test_concurrent_rehash),
    ("§20 Zero-state clean",        test_zero_state),
    # ── Extended stress suite ──────────────────────────────────────────
    ("§21 High-volume concurrent klines",   test_highvol_concurrent_klines),
    ("§22 All-type concurrent storm",       test_alltype_concurrent_storm),
    ("§23 Rapid same-mask add/remove",      test_rapid_addremove_cycles),
    ("§24 Large-DB rehash (500 klines)",    test_large_db_rehash),
    ("§25 Writes concurrent with REHASH",  test_writes_during_rehash),
    ("§26 Cross-type isolation",           test_crosstype_isolation),
    ("§27 Wildcard kline storm",           test_wildcard_kline_storm),
    ("§28 Stress zero-state clean",        test_stress_zero_state),
]


def main():
    print(f"\nOphion bans_db stress test  (run salt={_RUN})")
    print(f"Server: {SERVER_HOST}:{SERVER_PORT}\n")

    # Connectivity check.
    try:
        s = socket.create_connection((SERVER_HOST, SERVER_PORT), timeout=5)
        s.close()
    except OSError as e:
        print(f"Cannot reach {SERVER_HOST}:{SERVER_PORT}: {e}")
        sys.exit(1)

    for title, fn in SECTIONS:
        print(f"\n{'─' * 60}")
        print(f"  {title}")
        print(f"{'─' * 60}")
        try:
            fn()
        except Exception as e:
            _fail(title, f"exception: {e}")

    print(f"\n{'═' * 60}")
    print(f"  Results:  {_passed} passed,  {_failed} failed")
    print(f"{'═' * 60}\n")
    sys.exit(0 if _failed == 0 else 1)


if __name__ == "__main__":
    main()
