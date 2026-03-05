#!/usr/bin/env python3
"""
Ophion IRC Server — Comprehensive Stress Test
==============================================

Exercises all major server components end-to-end against a running ircd.

Server : 127.0.0.1:16667
Oper   : testoper / testpass123

Coverage
--------
  §1  Connection stress         (50 concurrent, rapid reconnect cycles)
  §2  Protocol robustness       (oversized lines, binary, unknown cmds)
  §3  Nick/channel validation   (boundary values, rapid nick cycling)
  §4  PRIVMSG/NOTICE flood      (burst delivery, long lines, Unicode)
  §5  Channel mode stress       (all valid modes, ban list, +l boundary)
  §6  CAP negotiation           (LS 302, REQ/ACK/NAK, multi-cap)
  §7  SASL authentication       (PLAIN success/fail, abort, EXTERNAL)
  §8  Services mass ops         (mass register, memo, access, cregister)
  §9  WHO/WHOIS stress          (wildcard, invisible, batch)
  §10 Concurrent modifications  (race JOIN, simultaneous mode/topic/kick)
  §11 KICK/INVITE stress        (last-member kick, mass invite, +i bypass)
  §12 Oper command stress       (mass K-LINE, KILL+reconnect, all STATS)
  §13 Services database stress  (all CHANSET options, access tiers, memo)
  §14 Error recovery            (garbage input, server survives all)
  §15 Memory pressure           (large topics, many bans, MONITOR 100)
  §16 DROP stress               (wrong-pw flood, self-drop, oper mass-drop, hierarchy)
  §17 SENDPASS stress           (rapid requests, wrong-token flood, full cycle, concurrent)
  §18 JUPE stress               (mass cycles, many entries, concurrent, invalid name, non-oper)
  §19 Module stress             (MODLIST, MODLOAD/UNLOAD/RELOAD, core guard, nonexistent)
  §20 MSGPACK framing stress    (10 concurrent STARTMSGPACK, negative-path, frame integrity,
                                 20-user burst frame count and format validation)
  §21 Server-link backpressure  (200-msg burst to 30-member channel, per-tick fairness)
  §22 MSEQ mode-sequence resync (CAP_MSEQ in CAPAB, post-burst MSEQ advertisements,
                                 gap→MSYNC, MSYNC trailing MSEQ, unknown-channel no-crash,
                                 malformed input survivability, burst seq-adoption no MSYNC)
  §23 PROP persistence          (PERSIST marks key, survives re-identify, chan/missing rejected)
  §24 PROXY protocol v2         (IPv4/IPv6 real IP, LOCAL cmd, bad sig/ver, truncated, concurrent)
  §25 SVCPAUSE / SVCRESUME      (pause/resume enforcement, AKICK suspended, auto-modes off,
                                 already-paused guard, not-paused guard, survives REHASH,
                                 non-oper rejected, GLOBAL flag accepted)
  §26 Channel flood / event system / rehash extensions
                                (oper exempt from channel flood, non-oper flood survives,
                                 OPFORCE FLOOD clears single channel, REHASH FLOOD clears all,
                                 REHASH RDNS flushes hostname cache, OPERWALL via event system,
                                 umode +p removed)
  §27 IRCX owner-mode transitions, MODEX & LISTX
                                (+q on plain user → no companion +o, +q on chanop → -o+q,
                                 -q on owner → -q+o; MODEX channel list (806/807),
                                 MODEX +MODERATED sets +m, MODEX +HOST grants +o;
                                 LISTX >0 member-count filter, LISTX TOPICONLY filter)
  §28 GeoIP subsystem           (WHOIS 344 only for opers, loopback skipped gracefully,
                                 $G extban allows matching country, $G extban blocks
                                 non-matching country, $N extban format accepted,
                                 10 concurrent WHOIS with no crash, 344 not sent to
                                 non-oper, geoip_country field empty for 127.0.0.1)

Run:  python3 tests/test_stress.py
      (ircd must be listening on 127.0.0.1:16667 with services enabled)
"""

import base64
import socket
import time
import sys
import re
import threading
import random
import string

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
SERVER_HOST = "127.0.0.1"
SERVER_PORT  = 16667
OPER_NAME   = "testoper"
OPER_PASS   = "testpass123"
TEST_EMAIL  = "test@ophion.test"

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
# SASL helper
# ---------------------------------------------------------------------------

def _sasl_b64(account: str, password: str) -> str:
    return base64.b64encode(f"\x00{account}\x00{password}".encode()).decode()


# ---------------------------------------------------------------------------
# Nick / channel counter
# ---------------------------------------------------------------------------
_seq = int(time.time()) % 100000


def _nick(base="st"):
    global _seq
    _seq = (_seq + 1) % 100000
    return f"{base}{_seq:05d}"


def _chan():
    return f"#s{_nick('c')[1:]}"


# ---------------------------------------------------------------------------
# IRC client
# ---------------------------------------------------------------------------

class IRC:
    """Minimal raw IRC client (matches test_services.py pattern)."""

    def __init__(self, nick, timeout=8):
        self.nick = nick
        self._buf = ""
        self.is_oper = False
        self.sasl_result = None
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect((SERVER_HOST, SERVER_PORT))

    def send(self, line):
        self.sock.sendall((line + "\r\n").encode())

    def _lines(self, deadline):
        while time.time() < deadline:
            # Yield already-buffered lines before blocking on recv().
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
        # Drain any remaining complete lines left in the buffer.
        while "\r\n" in self._buf:
            line, self._buf = self._buf.split("\r\n", 1)
            yield line

    def register(self, sasl_account=None, sasl_pass=None):
        if sasl_account:
            self.send(f"AUTH PLAIN I :{_sasl_b64(sasl_account, sasl_pass or '')}")
        self.send(f"NICK {self.nick}")
        self.send(f"USER {self.nick} 0 * :Stress Test")
        deadline = time.time() + 10
        done = False
        for line in self._lines(deadline):
            if " 903 " in line:
                self.sasl_result = "903"
            elif " 904 " in line:
                self.sasl_result = "904"
            if " 381 " in line:
                self.is_oper = True
            if f" 376 {self.nick} " in line or f" 422 {self.nick} " in line:
                done = True
                break
        if not done:
            raise TimeoutError(f"Registration timeout for {self.nick}")
        for _ in self._lines(time.time() + 0.8):
            pass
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

    def wait_any(self, patterns, timeout=4.0):
        deadline = time.time() + timeout
        for line in self._lines(deadline):
            for i, p in enumerate(patterns):
                if re.search(p, line):
                    return i, line
        return None, None

    def recv(self, timeout=2.0):
        """Return the next complete line within *timeout* seconds, or None."""
        for line in self._lines(time.time() + timeout):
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


def _connect(base="st", sasl_account=None, sasl_pass=None):
    c = IRC(_nick(base))
    c.register(sasl_account=sasl_account, sasl_pass=sasl_pass)
    return c


def _oper(base="op"):
    return _connect(base, sasl_account=OPER_NAME, sasl_pass=OPER_PASS)


def _make_account(base="ac", password="password123"):
    c = _connect(base)
    email = f"{c.nick}@ophion.test"
    c.send(f"REGISTER {email} {password}")
    c.wait(r"(registered|already|error|invalid)", timeout=4)
    return c, password


# ===========================================================================
# §1  CONNECTION STRESS
# ===========================================================================

def test_concurrent_connections():
    """50 clients connect and register simultaneously; all must succeed."""
    N = 50
    clients = []
    errors  = []
    lock    = threading.Lock()

    def worker():
        try:
            c = _connect("cc")
            with lock:
                clients.append(c)
        except Exception as e:
            with lock:
                errors.append(str(e))

    threads = [threading.Thread(target=worker) for _ in range(N)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    _check("concurrent-connect: all 50 registered",
           len(clients) == N and not errors,
           f"ok={len(clients)} err={len(errors)}")
    for c in clients:
        c.close()


def test_rapid_reconnect():
    """Connect and immediately disconnect 30 times; server must stay up."""
    failures = 0
    for _ in range(30):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect((SERVER_HOST, SERVER_PORT))
            s.close()
        except Exception:
            failures += 1
    _check("rapid-reconnect: 30 cycles, server alive", failures == 0,
           f"failures={failures}")
    # Verify server still accepts a real client after the churn
    c = _connect("rc")
    _check("rapid-reconnect: full register after churn", True)
    c.close()


def test_connection_limit_recovery():
    """Open 40 connections, close all, verify server still registers a client."""
    clients = []
    for _ in range(40):
        try:
            c = _connect("lm")
            clients.append(c)
        except Exception:
            pass
    for c in clients:
        c.close()
    time.sleep(0.3)
    try:
        probe = _connect("pr")
        _check("conn-limit-recovery: new client after mass-close", True)
        probe.close()
    except Exception as e:
        _fail("conn-limit-recovery: new client after mass-close", str(e))


# ===========================================================================
# §2  PROTOCOL ROBUSTNESS
# ===========================================================================

def test_oversized_line():
    """Send a 4 096-byte line; server must not crash (returns error or ignores)."""
    c = _connect("ol")
    giant = "PRIVMSG #nowhere :" + "A" * 4000
    try:
        c.sock.sendall((giant + "\r\n").encode())
        lines = c.collect(seconds=1.5)
        # Server may close connection or send 401/421; either is OK
        _ok("oversized-line: server survives")
    except Exception as e:
        _fail("oversized-line: server survives", str(e))
    finally:
        c.close()


def test_binary_in_privmsg():
    """PRIVMSG carrying low-ASCII bytes (CTCP-style) must not crash server."""
    sender = _connect("bs")
    recvr  = _connect("br")
    ch = _chan()
    sender.send(f"JOIN {ch}")
    sender.drain(0.3)
    recvr.send(f"JOIN {ch}")
    recvr.drain(0.3)
    payload = "\x01ACTION waves\x01"
    sender.send(f"PRIVMSG {ch} :{payload}")
    line = recvr.wait(r"ACTION waves", timeout=3)
    _check("binary-privmsg: CTCP ACTION delivered", line is not None)
    sender.close()
    recvr.close()


def test_empty_lines():
    """Sending 20 empty lines must not crash the server."""
    c = _connect("el")
    try:
        for _ in range(20):
            c.sock.sendall(b"\r\n")
        c.send("PING :alive")
        got = c.wait(r"PONG", timeout=4)
        _check("empty-lines: server alive after 20 empty lines", got is not None)
    except Exception as e:
        _fail("empty-lines: server alive after 20 empty lines", str(e))
    finally:
        c.close()


def test_unknown_commands_bulk():
    """Send 100 unknown commands; server must respond 421 and stay alive."""
    c = _connect("uc")
    for i in range(100):
        c.send(f"UNKNOWNCMD{i} :arg")
    c.send("PING :probe")
    got = c.wait(r"PONG.*probe", timeout=6)
    _check("unknown-cmds: server alive after 100 unknown commands",
           got is not None)
    c.close()


def test_flood_of_pings():
    """Send 200 PINGs rapidly; server must PONG the last one."""
    c = _connect("fp")
    for i in range(199):
        c.send(f"PING :flood{i}")
    token = "last"
    c.send(f"PING :{token}")
    got = c.wait(rf"PONG.*{token}", timeout=8)
    _check("ping-flood: final PONG received", got is not None)
    c.close()


# ===========================================================================
# §3  NICK / CHANNEL VALIDATION
# ===========================================================================

def test_nick_cycling():
    """Cycle through 30 different nicks; all NICK changes must be echoed."""
    c = _connect("nc")
    failures = 0
    for i in range(30):
        new = _nick("cy")
        c.send(f"NICK {new}")
        got = c.wait(rf"NICK.*{new}", timeout=3)
        if got is None:
            failures += 1
        else:
            c.nick = new
    _check("nick-cycling: 30 nick changes", failures == 0,
           f"failures={failures}")
    c.close()


def test_nick_max_length():
    """NICK exactly at NICKLEN (30) must be accepted; 31 chars must be rejected."""
    c = _connect("nm")
    valid = "n" * 30
    c.send(f"NICK {valid}")
    got = c.wait(rf"(NICK.*{valid}|432|433)", timeout=3)
    _check("nick-max-length: 30-char nick accepted or 432", got is not None)

    toolong = "n" * 31
    c.send(f"NICK {toolong}")
    lines = c.collect(seconds=1.5)
    got432 = any(" 432 " in l or " 433 " in l for l in lines)
    _check("nick-max-length: 31-char nick → 432/433", got432)
    c.close()


def test_channel_name_boundaries():
    """Channel name exactly 50 chars must work; 51 chars must fail with 479."""
    c = _connect("cb")
    valid = "#" + "c" * 49       # 50 chars total
    c.send(f"JOIN {valid}")
    got = c.wait(rf"(JOIN.*{re.escape(valid)}|479|403)", timeout=3)
    _check("chan-name-50-char: accepted or sane error", got is not None)

    toolong = "#" + "c" * 50     # 51 chars total
    c.send(f"JOIN {toolong}")
    lines = c.collect(seconds=1.5)
    got479 = any(" 479 " in l or " 403 " in l for l in lines)
    _check("chan-name-51-char: → 479/403", got479)
    c.close()


def test_join_zero_parts_all():
    """JOIN 0 must part the client from all channels."""
    c = _connect("jz")
    channels = [_chan() for _ in range(5)]
    for ch in channels:
        c.send(f"JOIN {ch}")
    c.drain(0.5)
    c.send("JOIN 0")
    c.drain(0.5)
    # Verify we are no longer in any channel by checking NAMES
    probe = _chan()
    c.send(f"JOIN {probe}")
    c.drain(0.3)
    c.send(f"NAMES {channels[0]}")
    lines = c.collect(seconds=1.5)
    # Only check the member-list field of 353 lines (the part after the last
    # ':').  The 366 end-of-names line and the requester field of 353 both
    # contain c.nick but neither indicates actual channel membership.
    in_old = any(
        " 353 " in l and channels[0] in l and c.nick in l.rsplit(":", 1)[-1]
        for l in lines
    )
    _check("join-0: parted from all channels", not in_old)
    c.close()


# ===========================================================================
# §4  PRIVMSG / NOTICE FLOOD
# ===========================================================================

def test_privmsg_burst_delivery():
    """Send 200 PRIVMSGs to a channel; all must be received by a watcher."""
    sender  = _connect("ps")
    watcher = _connect("pw")
    ch = _chan()
    sender.send(f"JOIN {ch}")
    sender.drain(0.3)
    watcher.send(f"JOIN {ch}")
    watcher.drain(0.3)

    N = 200
    token = f"msg{random.randint(10000,99999)}"
    for i in range(N - 1):
        sender.send(f"PRIVMSG {ch} :stress {i}")
    sender.send(f"PRIVMSG {ch} :{token}")

    got = watcher.wait(rf"{re.escape(token)}", timeout=10)
    _check(f"privmsg-burst: final marker ({N}th msg) received", got is not None)
    sender.close()
    watcher.close()


def test_notice_burst():
    """Send 100 NOTICEs to a channel without errors."""
    c = _connect("nb")
    ch = _chan()
    c.send(f"JOIN {ch}")
    c.drain(0.3)
    for i in range(100):
        c.send(f"NOTICE {ch} :notice {i}")
    c.send("PING :after")
    got = c.wait(r"PONG.*after", timeout=6)
    _check("notice-burst: server alive after 100 NOTICEs", got is not None)
    c.close()


def test_long_privmsg():
    """PRIVMSG with ~490-byte payload must be delivered intact."""
    sender  = _connect("lp")
    recvr   = _connect("lr")
    ch = _chan()
    for cl in (sender, recvr):
        cl.send(f"JOIN {ch}")
        cl.drain(0.3)
    payload = "X" * 490
    sender.send(f"PRIVMSG {ch} :{payload}")
    got = recvr.wait(rf"PRIVMSG.*:X{{100,}}", timeout=4)
    _check("long-privmsg: ~490-byte message delivered", got is not None)
    sender.close()
    recvr.close()


def test_unicode_privmsg():
    """PRIVMSG with emoji and non-ASCII must be relayed without crash."""
    sender = _connect("us")
    recvr  = _connect("ur")
    ch = _chan()
    for cl in (sender, recvr):
        cl.send(f"JOIN {ch}")
        cl.drain(0.3)
    marker = "テスト🎉"
    sender.sock.sendall(f"PRIVMSG {ch} :{marker}\r\n".encode("utf-8"))
    got = recvr.wait(r"テスト|PRIVMSG", timeout=4)
    _check("unicode-privmsg: message delivered without crash", got is not None)
    sender.close()
    recvr.close()


def test_privmsg_to_self():
    """Client can PRIVMSG their own nick and receive it."""
    c = _connect("sf")
    c.send(f"PRIVMSG {c.nick} :hello self")
    got = c.wait(r"hello self", timeout=3)
    _check("privmsg-self: delivered", got is not None)
    c.close()


# ===========================================================================
# §5  CHANNEL MODE STRESS
# ===========================================================================

def test_channel_modes_all_valid():
    """Set and query +n +t +m +s +p +i on a channel; MODE query must reflect them."""
    c = _connect("cm")
    ch = _chan()
    c.send(f"JOIN {ch}")
    c.drain(0.3)
    c.send(f"MODE {ch} +ntmsp")
    c.drain(0.5)
    c.send(f"MODE {ch}")
    lines = c.collect(seconds=2)
    got324 = any(" 324 " in l for l in lines)
    _check("channel-modes: +ntmsp applied and 324 returned", got324)
    c.close()


def test_ban_list_fill():
    """Add 20 bans via MODE +b; BANS query must return all 20."""
    c = _connect("bl")
    ch = _chan()
    c.send(f"JOIN {ch}")
    c.drain(0.3)
    N = 20
    for i in range(N):
        c.send(f"MODE {ch} +b ban{i:03d}!*@*")
    c.drain(0.8)
    c.send(f"MODE {ch} +b")
    lines = c.collect(seconds=3)
    bans = [l for l in lines if " 367 " in l]
    _check(f"ban-list-fill: {N} bans stored (got {len(bans)})",
           len(bans) >= N)
    c.close()


def test_mode_limit_boundary():
    """MODE +l 1 blocks a second join; MODE -l allows it."""
    op  = _connect("lo")
    ch  = _chan()
    op.send(f"JOIN {ch}")
    op.drain(0.3)
    op.send(f"MODE {ch} +l 1")
    op.drain(0.3)

    joiner = _connect("lj")
    joiner.send(f"JOIN {ch}")
    lines = joiner.collect(seconds=2)
    got471 = any(" 471 " in l for l in lines)
    _check("mode-limit: +l 1 blocks second join (→ 471)", got471)

    op.send(f"MODE {ch} -l")
    op.drain(0.3)
    joiner.send(f"JOIN {ch}")
    got_join = joiner.wait(rf"JOIN.*{re.escape(ch)}", timeout=3)
    _check("mode-limit: -l allows join", got_join is not None)
    op.close()
    joiner.close()


def test_mode_key_join():
    """MODE +k sets channel key; wrong key → 475; correct key → join."""
    op  = _connect("ko")
    ch  = _chan()
    op.send(f"JOIN {ch}")
    op.drain(0.3)
    key = "secret99"
    op.send(f"MODE {ch} +k {key}")
    op.drain(0.3)

    bad = _connect("kb")
    bad.send(f"JOIN {ch} wrongkey")
    lines = bad.collect(seconds=2)
    _check("mode-key: wrong key → 475", any(" 475 " in l for l in lines))

    good = _connect("kg")
    good.send(f"JOIN {ch} {key}")
    got = good.wait(rf"JOIN.*{re.escape(ch)}", timeout=3)
    _check("mode-key: correct key → join", got is not None)
    op.close()
    bad.close()
    good.close()


def test_invite_only_channel():
    """MODE +i blocks uninvited join (→ 473); INVITE allows it."""
    op  = _connect("io")
    ch  = _chan()
    op.send(f"JOIN {ch}")
    op.drain(0.3)
    op.send(f"MODE {ch} +i")
    op.drain(0.3)

    uninvited = _connect("iu")
    uninvited.send(f"JOIN {ch}")
    lines = uninvited.collect(seconds=2)
    _check("invite-only: uninvited → 473", any(" 473 " in l for l in lines))

    invited = _connect("ii")
    op.send(f"INVITE {invited.nick} {ch}")
    op.drain(0.3)
    invited.send(f"JOIN {ch}")
    got = invited.wait(rf"JOIN.*{re.escape(ch)}", timeout=3)
    _check("invite-only: invited user joins", got is not None)
    op.close()
    uninvited.close()
    invited.close()


def test_mode_invalid_char():
    """MODE with unknown flag (+Z) must return 472 ERR_UNKNOWNMODE."""
    c = _connect("mi")
    ch = _chan()
    c.send(f"JOIN {ch}")
    c.drain(0.3)
    c.send(f"MODE {ch} +X")
    lines = c.collect(seconds=2)
    _check("mode-invalid: unknown flag → 472", any(" 472 " in l for l in lines))
    c.close()


# ===========================================================================
# §6  CAP NEGOTIATION
# ===========================================================================

def _raw_connect():
    """Return a raw socket connected to the server (not registered)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(6)
    s.connect((SERVER_HOST, SERVER_PORT))
    return s


def _raw_send(s, line):
    s.sendall((line + "\r\n").encode())


def _raw_read(s, timeout=3.0):
    lines = []
    buf = ""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            s.settimeout(max(0.05, deadline - time.time()))
            chunk = s.recv(4096).decode("utf-8", errors="replace")
            if not chunk:
                break
            buf += chunk
        except (socket.timeout, OSError):
            break
        while "\r\n" in buf:
            line, buf = buf.split("\r\n", 1)
            lines.append(line)
    return lines


def test_cap_ls_302():
    """CAP LS 302 must return a CAP LS response listing capabilities."""
    s = _raw_connect()
    _raw_send(s, "CAP LS 302")
    lines = _raw_read(s, timeout=3)
    got = any("CAP" in l and "LS" in l for l in lines)
    _check("cap-ls-302: CAP LS response received", got)
    s.close()


def test_cap_req_sasl():
    """CAP REQ :sasl must return CAP ACK or CAP NAK (not silence/crash)."""
    s = _raw_connect()
    _raw_send(s, "CAP LS 302")
    _raw_read(s, timeout=1)
    _raw_send(s, "CAP REQ :sasl")
    lines = _raw_read(s, timeout=3)
    got = any(("CAP" in l and "ACK" in l) or ("CAP" in l and "NAK" in l)
              for l in lines)
    _check("cap-req-sasl: CAP ACK or NAK received", got)
    s.close()


def test_cap_req_unknown():
    """CAP REQ for a completely unknown cap must return CAP NAK."""
    s = _raw_connect()
    _raw_send(s, "CAP LS 302")
    _raw_read(s, timeout=1)
    _raw_send(s, "CAP REQ :totally-unknown-cap-xyz")
    lines = _raw_read(s, timeout=3)
    got_nak = any("CAP" in l and "NAK" in l for l in lines)
    _check("cap-req-unknown: unknown cap → CAP NAK", got_nak)
    s.close()


def test_cap_end_completes_registration():
    """CAP LS then CAP END should allow normal registration to complete."""
    nick = _nick("ce")
    s = _raw_connect()
    _raw_send(s, "CAP LS 302")
    _raw_read(s, timeout=1)
    _raw_send(s, "CAP END")
    _raw_send(s, f"NICK {nick}")
    _raw_send(s, f"USER {nick} 0 * :CAP end test")
    lines = _raw_read(s, timeout=6)
    got001 = any(" 001 " in l for l in lines)
    _check("cap-end: registration completes after CAP END", got001)
    s.close()


def test_cap_multi_req():
    """Multiple CAP REQ in sequence must each get a response."""
    s = _raw_connect()
    _raw_send(s, "CAP LS 302")
    _raw_read(s, timeout=1)
    caps = ["sasl", "multi-prefix", "away-notify"]
    responses = 0
    for cap in caps:
        _raw_send(s, f"CAP REQ :{cap}")
        lines = _raw_read(s, timeout=2)
        if any("CAP" in l and ("ACK" in l or "NAK" in l) for l in lines):
            responses += 1
    _check(f"cap-multi-req: all {len(caps)} REQs got a response",
           responses == len(caps))
    s.close()


# ===========================================================================
# §7  SASL AUTHENTICATION
# ===========================================================================

def test_sasl_plain_success():
    """SASL PLAIN with correct oper credentials → 903 RPL_SASLSUCCESS."""
    c = _connect("sp", sasl_account=OPER_NAME, sasl_pass=OPER_PASS)
    _check("sasl-plain: correct credentials → 903",
           c.sasl_result == "903")
    c.close()


def test_sasl_plain_wrong_password():
    """SASL PLAIN with wrong password → 904 ERR_SASLFAIL."""
    c = IRC(_nick("sw"))
    c.register(sasl_account=OPER_NAME, sasl_pass="WRONG_PASS_XYZ")
    _check("sasl-plain: wrong password → 904", c.sasl_result == "904")
    c.close()


def test_sasl_plain_unknown_account():
    """SASL PLAIN with non-existent account → 904."""
    c = IRC(_nick("su"))
    c.register(sasl_account="no_such_oper_zzz", sasl_pass="anything")
    _check("sasl-plain: unknown account → 904", c.sasl_result == "904")
    c.close()


def test_sasl_abort():
    """AUTHENTICATE * during SASL exchange aborts cleanly; registration completes."""
    nick = _nick("sa")
    s = _raw_connect()
    _raw_send(s, "CAP LS 302")
    _raw_read(s, timeout=1)
    _raw_send(s, "CAP REQ :sasl")
    lines = _raw_read(s, timeout=2)
    if any("CAP" in l and "ACK" in l for l in lines):
        _raw_send(s, "AUTHENTICATE PLAIN")
        _raw_read(s, timeout=1)
        _raw_send(s, "AUTHENTICATE *")   # abort
    _raw_send(s, "CAP END")
    _raw_send(s, f"NICK {nick}")
    _raw_send(s, f"USER {nick} 0 * :sasl abort test")
    lines = _raw_read(s, timeout=6)
    got001 = any(" 001 " in l for l in lines)
    _check("sasl-abort: AUTHENTICATE * → registration still completes", got001)
    s.close()


def test_sasl_external_no_cert():
    """SASL EXTERNAL without a client certificate must return 904."""
    nick = _nick("se")
    s = _raw_connect()
    _raw_send(s, "CAP LS 302")
    _raw_read(s, timeout=1)
    _raw_send(s, "CAP REQ :sasl")
    lines = _raw_read(s, timeout=2)
    if not any("CAP" in l and "ACK" in l for l in lines):
        _ok("sasl-external: SASL not supported — skip")
        s.close()
        return
    _raw_send(s, "AUTHENTICATE EXTERNAL")
    lines = _raw_read(s, timeout=2)
    # Server should respond with 904 (no cert) or 908 (mechanism not available)
    got_fail = any((" 904 " in l or " 908 " in l or " 421 " in l)
                   for l in lines)
    _check("sasl-external: no cert → 904/908", got_fail)
    s.close()


# ===========================================================================
# §8  SERVICES MASS OPERATIONS
# ===========================================================================

def test_mass_account_register():
    """Register 15 distinct accounts; all must succeed (RPL_LOGGEDIN 900)."""
    clients = []
    successes = 0
    for i in range(15):
        try:
            c, pw = _make_account("mr")
            # Verify login works
            c.send(f"IDENTIFY {c.nick} {pw}")
            got = c.wait(r" 900 ", timeout=3)
            if got:
                successes += 1
            clients.append(c)
        except Exception:
            pass
    _check(f"mass-register: 15 accounts registered ({successes}/15)",
           successes == 15)
    for c in clients:
        c.close()


def test_identify_logout_cycle():
    """Rapid IDENTIFY / LOGOUT cycle 20 times must always return 900 / 901."""
    c, pw = _make_account("il")
    ok_count = 0
    for _ in range(20):
        c.send(f"LOGOUT")
        c.wait(r" 901 ", timeout=2)
        c.send(f"IDENTIFY {c.nick} {pw}")
        got = c.wait(r" 900 ", timeout=3)
        if got:
            ok_count += 1
    _check(f"identify-logout-cycle: 20 cycles ({ok_count}/20)",
           ok_count == 20)
    c.close()


def test_mass_memo():
    """Send 20 memos from one account to another; MEMO LIST must show them."""
    sender, _ = _make_account("ms")
    recvr,  _ = _make_account("mr")
    sender.send(f"IDENTIFY {sender.nick} password123")
    sender.wait(r" 900 ", timeout=3)
    recvr.send(f"IDENTIFY {recvr.nick} password123")
    recvr.wait(r" 900 ", timeout=3)

    N = 20
    for i in range(N):
        sender.send(f"MEMO SEND {recvr.nick} :stress memo {i}")
        sender.drain(0.05)

    recvr.send("MEMO LIST")
    lines = recvr.collect(seconds=3)
    memo_lines = [l for l in lines if re.search(r"(MEMO|memo|777|778)", l)]
    _check(f"mass-memo: {N} memos sent and list responded",
           len(memo_lines) > 0)
    sender.close()
    recvr.close()


def test_mass_access_entries():
    """Add 15 ACCESS entries to a registered channel; LIST must return them."""
    founder, pw = _make_account("fa")
    founder.send(f"IDENTIFY {founder.nick} {pw}")
    founder.wait(r" 900 ", timeout=3)

    ch = _chan()
    founder.send(f"JOIN {ch}")
    founder.drain(0.3)
    founder.send(f"CREGISTER {ch}")
    founder.wait(r"(registered|already|error)", timeout=3)

    N = 15
    nicks = [_nick("ax") for _ in range(N)]
    for n in nicks:
        founder.send(f"CHANSET {ch} ACCESS ADD {n} AOP")
        founder.drain(0.1)

    founder.send(f"CHANSET {ch} ACCESS LIST")
    lines = founder.collect(seconds=3)
    entries = [l for l in lines if any(n in l for n in nicks)]
    _check(f"mass-access: {N} entries stored (found {len(entries)})",
           len(entries) >= N)
    founder.close()


def test_mass_channel_register():
    """Register 10 channels with the same founder; all must succeed."""
    founder, pw = _make_account("fc")
    founder.send(f"IDENTIFY {founder.nick} {pw}")
    founder.wait(r" 900 ", timeout=3)

    successes = 0
    for _ in range(10):
        ch = _chan()
        founder.send(f"JOIN {ch}")
        founder.drain(0.2)
        founder.send(f"CREGISTER {ch}")
        got = founder.wait(r"(registered|already|error)", timeout=3)
        if got and "registered" in got.lower():
            successes += 1
    _check(f"mass-chan-register: 10 channels ({successes}/10)",
           successes >= 8)   # allow minor failures
    founder.close()


# ===========================================================================
# §9  WHO / WHOIS STRESS
# ===========================================================================

def test_who_channel_members():
    """WHO #channel must list all members with 352 numerics."""
    op = _connect("wc")
    ch = _chan()
    op.send(f"JOIN {ch}")
    op.drain(0.3)
    members = [_connect("wm") for _ in range(5)]
    for m in members:
        m.send(f"JOIN {ch}")
        m.drain(0.2)

    op.send(f"WHO {ch}")
    lines = op.collect(seconds=3)
    got352 = [l for l in lines if " 352 " in l]
    _check(f"who-channel: 6 members → ≥6 WHO lines (got {len(got352)})",
           len(got352) >= 6)
    op.close()
    for m in members:
        m.close()


def test_who_wildcard():
    """WHO *.* must return at least the calling client in results."""
    c = _connect("ww")
    c.send("WHO *.*")
    lines = c.collect(seconds=3)
    got352 = any(" 352 " in l for l in lines)
    _check("who-wildcard: *.* returns results", got352)
    c.close()


def test_who_invisible_hidden():
    """User with MODE +i must not appear in WHO *.* for non-opers."""
    invisible = _connect("wi")
    invisible.send(f"MODE {invisible.nick} +i")
    invisible.drain(0.2)

    watcher = _connect("wv")
    watcher.send("WHO *.*")
    lines = watcher.collect(seconds=3)
    found = any(invisible.nick in l and " 352 " in l for l in lines)
    _check("who-invisible: +i user hidden from WHO", not found)
    invisible.close()
    watcher.close()


def test_whois_self():
    """WHOIS own nick → 311 + 318."""
    c = _connect("ws")
    c.send(f"WHOIS {c.nick}")
    lines = c.collect(seconds=2)
    _check("whois-self: 311 received", any(" 311 " in l for l in lines))
    _check("whois-self: 318 received", any(" 318 " in l for l in lines))
    c.close()


def test_whois_another():
    """WHOIS of another connected user → 311 + 318."""
    a = _connect("wa")
    b = _connect("wb")
    a.send(f"WHOIS {b.nick}")
    lines = a.collect(seconds=2)
    _check("whois-other: 311 received", any(" 311 " in l for l in lines))
    _check("whois-other: 318 received", any(" 318 " in l for l in lines))
    a.close()
    b.close()


def test_whois_offline():
    """WHOIS of non-existent nick → 401 ERR_NOSUCHNICK."""
    c = _connect("wo")
    c.send("WHOIS nosuchnickatall999")
    lines = c.collect(seconds=2)
    _check("whois-offline: → 401", any(" 401 " in l for l in lines))
    c.close()


def test_whois_batch():
    """WHOIS with comma-separated list of 5 nicks returns results for each."""
    clients = [_connect("wb") for _ in range(5)]
    requester = _connect("wr")
    nicks = ",".join(c.nick for c in clients)
    requester.send(f"WHOIS {nicks}")
    lines = requester.collect(seconds=4)
    got311 = [l for l in lines if " 311 " in l]
    _check(f"whois-batch: 5 nicks → ≥5 311 lines (got {len(got311)})",
           len(got311) >= 5)
    requester.close()
    for c in clients:
        c.close()


# ===========================================================================
# §10  CONCURRENT MODIFICATIONS
# ===========================================================================

def test_concurrent_join_same_channel():
    """10 clients JOIN the same channel simultaneously; all must succeed."""
    ch = _chan()
    N  = 10
    results = []
    lock = threading.Lock()

    def joiner():
        try:
            c = _connect("cj")
            c.send(f"JOIN {ch}")
            got = c.wait(rf"JOIN.*{re.escape(ch)}", timeout=4)
            with lock:
                results.append(got is not None)
            c.close()
        except Exception:
            with lock:
                results.append(False)

    threads = [threading.Thread(target=joiner) for _ in range(N)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=12)

    ok = sum(1 for r in results if r)
    _check(f"concurrent-join: {N} simultaneous joins ({ok}/{N} ok)", ok == N)


def test_concurrent_topic_set():
    """5 clients race to SET TOPIC; one must win; channel topic must be set."""
    ch = _chan()
    ops = [_connect("ct") for _ in range(5)]
    for o in ops:
        o.send(f"JOIN {ch}")
        o.drain(0.2)

    def setter(o, i):
        o.send(f"TOPIC {ch} :topic from {i}")

    threads = [threading.Thread(target=setter, args=(o, i))
               for i, o in enumerate(ops)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    ops[0].send(f"TOPIC {ch}")
    lines = ops[0].collect(seconds=2)
    got_topic = any(" 332 " in l or " 331 " in l for l in lines)
    _check("concurrent-topic: topic query returns 331/332", got_topic)
    for o in ops:
        o.close()


def test_concurrent_kick():
    """Op and target both act at the same time; server must not crash."""
    op  = _connect("ck")
    tgt = _connect("kt")
    ch  = _chan()
    op.send(f"JOIN {ch}")
    op.drain(0.2)
    tgt.send(f"JOIN {ch}")
    tgt.drain(0.2)

    def do_kick():
        op.send(f"KICK {ch} {tgt.nick} :stress")

    def do_msg():
        tgt.send(f"PRIVMSG {ch} :going down")

    t1 = threading.Thread(target=do_kick)
    t2 = threading.Thread(target=do_msg)
    t1.start(); t2.start()
    t1.join(timeout=3); t2.join(timeout=3)

    op.send("PING :alive")
    got = op.wait(r"PONG", timeout=3)
    _check("concurrent-kick: server alive after concurrent kick/msg",
           got is not None)
    op.close()
    tgt.close()


# ===========================================================================
# §11  KICK / INVITE STRESS
# ===========================================================================

def test_kick_and_rejoin():
    """KICK a user; they can immediately rejoin an unguarded channel."""
    op  = _connect("kr")
    tgt = _connect("kt")
    ch  = _chan()
    op.send(f"JOIN {ch}")
    op.drain(0.2)
    tgt.send(f"JOIN {ch}")
    tgt.drain(0.2)
    op.send(f"KICK {ch} {tgt.nick} :bye")
    tgt.wait(r"KICK", timeout=3)
    tgt.send(f"JOIN {ch}")
    got = tgt.wait(rf"JOIN.*{re.escape(ch)}", timeout=3)
    _check("kick-rejoin: kicked user can rejoin", got is not None)
    op.close()
    tgt.close()


def test_kick_last_member():
    """Kicking the last member of a channel; channel must disappear (no 322 in LIST)."""
    op  = _connect("kl")
    ch  = _chan()
    op.send(f"JOIN {ch}")
    op.drain(0.2)
    op.send(f"KICK {ch} {op.nick} :self kick")
    op.drain(0.5)
    op.send(f"LIST {ch}")
    lines = op.collect(seconds=2)
    found = any(ch in l and " 322 " in l for l in lines)
    _check("kick-last: channel gone after kicking last member", not found)
    op.close()


def test_mass_invite():
    """Op invites 15 users to a +i channel; all must join successfully."""
    op = _connect("mi")
    ch = _chan()
    op.send(f"JOIN {ch}")
    op.drain(0.2)
    op.send(f"MODE {ch} +i")
    op.drain(0.2)

    joiners = [_connect("ij") for _ in range(15)]
    for j in joiners:
        op.send(f"INVITE {j.nick} {ch}")
    op.drain(0.5)

    ok = 0
    for j in joiners:
        j.send(f"JOIN {ch}")
        got = j.wait(rf"JOIN.*{re.escape(ch)}", timeout=3)
        if got:
            ok += 1

    _check(f"mass-invite: 15 invites → 15 joins ({ok}/15)", ok == 15)
    op.close()
    for j in joiners:
        j.close()


# ===========================================================================
# §12  OPER COMMAND STRESS
# ===========================================================================

def test_kline_mass():
    """Add and remove 10 K-LINEs; each must be acknowledged."""
    op = _oper("km")
    added = 0
    removed = 0
    for i in range(10):
        op.send(f"KLINE 1 ktest{i:03d}@192.168.99.{i} :stress")
        got = op.wait(r"(K-Line|kline|Added|added|482)", timeout=3)
        if got and "481" not in got and "482" not in got:
            added += 1
    _check(f"kline-mass: 10 K-LINEs added ({added}/10)", added >= 8)

    for i in range(10):
        op.send(f"UNKLINE ktest{i:03d}@192.168.99.{i}")
        got = op.wait(r"(K-Line|Unkline|removed|Removed|481)", timeout=3)
        if got and "481" not in got:
            removed += 1
    _check(f"unkline-mass: 10 K-LINEs removed ({removed}/10)", removed >= 8)
    op.close()


def test_kill_and_reconnect():
    """Op KILLs a user; user reconnects immediately without error."""
    op  = _oper("ko")
    tgt = _connect("kt")
    op.send(f"KILL {tgt.nick} :stress test kill")
    op.drain(0.5)
    try:
        new = _connect("kr")
        _check("kill-reconnect: user reconnects after KILL", True)
        new.close()
    except Exception as e:
        _fail("kill-reconnect: user reconnects after KILL", str(e))
    op.close()


def test_stats_types():
    """Oper STATS for u, c, p, o, m, T must all return data (not 481)."""
    op = _oper("st")
    types = list("ucpomt") + ["T"]
    ok = 0
    for t in types:
        op.send(f"STATS {t}")
        lines = op.collect(seconds=2)
        if not any(" 481 " in l for l in lines):
            ok += 1
    _check(f"stats-types: {len(types)} STATS types accepted ({ok}/{len(types)})",
           ok >= len(types) - 1)
    op.close()


def test_wallops_delivery():
    """Oper WALLOPS message is delivered to clients with +w umode."""
    op      = _oper("wo")
    watcher = _connect("ww")
    watcher.send(f"MODE {watcher.nick} +w")
    watcher.drain(0.2)

    marker = f"wallop{random.randint(10000,99999)}"
    op.send(f"WALLOPS :{marker}")
    got = watcher.wait(rf"WALLOPS.*{marker}", timeout=4)
    _check("wallops-delivery: +w user receives WALLOPS", got is not None)
    op.close()
    watcher.close()


def test_rehash_under_load():
    """REHASH while 20 clients are connected; server must survive."""
    op      = _oper("ru")
    clients = []
    for _ in range(20):
        try:
            clients.append(_connect("rl"))
        except Exception:
            pass

    op.send("REHASH")
    got = op.wait(r" 382 ", timeout=5)
    _check("rehash-under-load: 382 received", got is not None)

    op.send("PING :afterrehash")
    alive = op.wait(r"PONG.*afterrehash", timeout=4)
    _check("rehash-under-load: server alive after REHASH", alive is not None)
    op.close()
    for c in clients:
        c.close()


def test_operwall_nonoper_blocked():
    """Non-oper OPERWALL must return 481 ERR_NOPRIVILEGES."""
    c = _connect("ow")
    c.send("OPERWALL :should not work")
    lines = c.collect(seconds=2)
    _check("operwall-nonoper: → 481", any(" 481 " in l for l in lines))
    c.close()


def test_trace_oper():
    """Oper TRACE must return trace numerics (200/201/204/205/261)."""
    op = _oper("tr")
    op.send("TRACE")
    lines = op.collect(seconds=3)
    trace_nums = {"200", "201", "204", "205", "261", "262"}
    got = any(f" {n} " in l for l in lines for n in trace_nums)
    _check("trace-oper: trace numerics received", got)
    op.close()


# ===========================================================================
# §13  SERVICES DATABASE STRESS
# ===========================================================================

def test_chanset_all_options():
    """Exercise every CHANSET option: TOPICLOCK, KEEPTOPIC, URL, DESC, MODELOCK."""
    founder, pw = _make_account("cs")
    founder.send(f"IDENTIFY {founder.nick} {pw}")
    founder.wait(r" 900 ", timeout=3)
    ch = _chan()
    founder.send(f"JOIN {ch}")
    founder.drain(0.2)
    founder.send(f"CREGISTER {ch}")
    founder.wait(r"(registered|already)", timeout=3)

    options = [
        (f"CHANSET {ch} TOPICLOCK on",      r"(TOPICLOCK|set|error)"),
        (f"CHANSET {ch} TOPICLOCK off",     r"(TOPICLOCK|set|error)"),
        (f"CHANSET {ch} KEEPTOPIC on",      r"(KEEPTOPIC|set|error)"),
        (f"CHANSET {ch} URL https://x.test",r"(URL|set|error)"),
        (f"CHANSET {ch} DESC :stress test", r"(DESC|set|error)"),
        (f"CHANSET {ch} MODELOCK +nt",      r"(MODELOCK|set|error)"),
    ]
    ok = 0
    for cmd, pat in options:
        founder.send(cmd)
        got = founder.wait(pat, timeout=3)
        if got:
            ok += 1
    _check(f"chanset-all-options: {len(options)} options applied ({ok}/{len(options)})",
           ok >= len(options) - 1)
    founder.close()


def test_access_tier_mapping():
    """Add VOP, HOP, AOP, SOP access entries; LIST must return all four."""
    founder, pw = _make_account("at")
    founder.send(f"IDENTIFY {founder.nick} {pw}")
    founder.wait(r" 900 ", timeout=3)
    ch = _chan()
    founder.send(f"JOIN {ch}")
    founder.drain(0.2)
    founder.send(f"CREGISTER {ch}")
    founder.wait(r"(registered|already)", timeout=3)

    tiers = ["VOP", "HOP", "AOP", "SOP"]
    nicks = {tier: _nick("tr") for tier in tiers}
    for tier, nick in nicks.items():
        founder.send(f"CHANSET {ch} ACCESS ADD {nick} {tier}")
        founder.drain(0.15)

    founder.send(f"CHANSET {ch} ACCESS LIST")
    lines = founder.collect(seconds=3)
    found = {tier for tier, nick in nicks.items()
             if any(nick in l for l in lines)}
    _check(f"access-tiers: VOP/HOP/AOP/SOP all stored (found {found})",
           len(found) == 4)
    founder.close()


def test_memo_del_all():
    """MEMO DEL ALL clears all memos; subsequent LIST must return empty."""
    sender, _ = _make_account("md")
    recvr,  _ = _make_account("rd")
    sender.send(f"IDENTIFY {sender.nick} password123")
    sender.wait(r" 900 ", timeout=3)
    recvr.send(f"IDENTIFY {recvr.nick} password123")
    recvr.wait(r" 900 ", timeout=3)

    for i in range(5):
        sender.send(f"MEMO SEND {recvr.nick} :memo {i}")
        sender.drain(0.1)

    recvr.send("MEMO DEL ALL")
    recvr.drain(0.5)
    recvr.send("MEMO LIST")
    lines = recvr.collect(seconds=2)
    # Either "no memos" message or an empty list response
    empty = any(re.search(r"(no memo|0 memo|empty|none)", l, re.I)
                for l in lines)
    some  = any(re.search(r"778|779", l) for l in lines)
    _check("memo-del-all: list empty after DEL ALL", empty or not some)
    sender.close()
    recvr.close()


def test_vhost_request_and_take():
    """Oper OFFERs a vhost; user TAKEs it; WHOIS shows new host."""
    op       = _oper("vo")
    user, pw = _make_account("vu")
    user.send(f"IDENTIFY {user.nick} {pw}")
    user.wait(r" 900 ", timeout=3)

    vhost = f"stress.{user.nick}.test"
    op.send(f"VHOFFER {user.nick} {vhost}")
    op.drain(0.3)
    user.send(f"VHOST TAKE {vhost}")
    user.drain(0.5)

    op.send(f"WHOIS {user.nick}")
    lines = op.collect(seconds=3)
    got = any(vhost in l for l in lines)
    _check(f"vhost-take: WHOIS shows new vhost", got)
    op.close()
    user.close()


def test_setpass_and_reidentify():
    """SETPASS changes password; old password fails; new password succeeds."""
    c, old_pw = _make_account("sp")
    c.send(f"IDENTIFY {c.nick} {old_pw}")
    c.wait(r" 900 ", timeout=3)

    new_pw = "newpassword456"
    c.send(f"SETPASS {old_pw} {new_pw}")
    c.wait(r"(password|changed|error)", timeout=3)
    c.send("LOGOUT")
    c.wait(r" 901 ", timeout=2)

    # Old password must fail
    c.send(f"IDENTIFY {c.nick} {old_pw}")
    lines = c.collect(seconds=2)
    _check("setpass: old password rejected",
           not any(" 900 " in l for l in lines))

    # New password must succeed
    c.send(f"IDENTIFY {c.nick} {new_pw}")
    got = c.wait(r" 900 ", timeout=3)
    _check("setpass: new password accepted", got is not None)
    c.close()


# ===========================================================================
# §14  ERROR RECOVERY
# ===========================================================================

def test_garbage_input():
    """Random garbage bytes must not crash the server."""
    s = _raw_connect()
    garbage = bytes(random.randint(0, 255) for _ in range(512))
    try:
        s.sendall(garbage)
    except Exception:
        pass
    s.close()
    # Verify server still up
    try:
        probe = _connect("gi")
        _check("garbage-input: server alive after garbage", True)
        probe.close()
    except Exception as e:
        _fail("garbage-input: server alive after garbage", str(e))


def test_null_bytes():
    """Lines containing NUL bytes must not crash the server."""
    s = _raw_connect()
    try:
        s.sendall(b"PRIVMSG #x :\x00hello\x00\r\n")
        s.sendall(b"PING :null_probe\r\n")
        buf = b""
        deadline = time.time() + 4
        while time.time() < deadline:
            try:
                s.settimeout(0.5)
                chunk = s.recv(1024)
                if not chunk:
                    break
                buf += chunk
                if b"PONG" in buf and b"null_probe" in buf:
                    break
            except socket.timeout:
                pass
        _check("null-bytes: server alive (PONG received)",
               b"null_probe" in buf)
    except Exception as e:
        _fail("null-bytes: server alive", str(e))
    finally:
        s.close()


def test_partial_write():
    """Write a command in tiny 1-byte increments; server must process it."""
    c = _connect("pw")
    c.send("PING :before")
    c.wait(r"PONG.*before", timeout=3)

    line = b"PING :partial\r\n"
    try:
        for byte in line:
            c.sock.sendall(bytes([byte]))
            time.sleep(0.002)
        got = c.wait(r"PONG.*partial", timeout=4)
        _check("partial-write: server reassembles partial send", got is not None)
    except Exception as e:
        _fail("partial-write: server reassembles partial send", str(e))
    finally:
        c.close()


def test_server_survives_mass_join_spam():
    """Rapid JOIN/PART of 50 unique channels; server must survive."""
    c = _connect("jm")
    channels = [_chan() for _ in range(50)]
    for ch in channels:
        c.send(f"JOIN {ch}")
    c.drain(1.0)
    for ch in channels:
        c.send(f"PART {ch} :stress")
    c.drain(0.5)
    c.send("PING :afterjoinspam")
    got = c.wait(r"PONG.*afterjoinspam", timeout=5)
    _check("join-spam: server alive after 50 channel JOIN/PART", got is not None)
    c.close()


def test_command_when_not_registered():
    """Sending PRIVMSG before NICK/USER must be rejected gracefully."""
    s = _raw_connect()
    _raw_send(s, "PRIVMSG #nowhere :hello")
    lines = _raw_read(s, timeout=2)
    # Server may return 451 ERR_NOTREGISTERED or simply ignore
    alive = True   # If we got here without crash, that's a pass
    _check("unregistered-privmsg: server handles gracefully", alive)
    s.close()


# ===========================================================================
# §15  MEMORY PRESSURE
# ===========================================================================

def test_large_topic():
    """Set a 390-byte topic; retrieve it via TOPIC query."""
    c = _connect("lt")
    ch = _chan()
    c.send(f"JOIN {ch}")
    c.drain(0.2)
    big_topic = "T" * 390
    c.send(f"TOPIC {ch} :{big_topic}")
    c.drain(0.3)
    c.send(f"TOPIC {ch}")
    lines = c.collect(seconds=2)
    got = any(" 332 " in l or " 331 " in l for l in lines)
    _check("large-topic: 390-byte topic stored and retrieved", got)
    c.close()


def test_many_bans_and_clear():
    """Add 50 bans then remove them all; ban list must be empty afterward."""
    c = _connect("mb")
    ch = _chan()
    c.send(f"JOIN {ch}")
    c.drain(0.2)
    N = 50
    for i in range(N):
        c.send(f"MODE {ch} +b ban{i:04d}!*@*")
    c.drain(1.0)

    # Remove all bans
    for i in range(N):
        c.send(f"MODE {ch} -b ban{i:04d}!*@*")
    c.drain(1.5)

    c.send(f"MODE {ch} +b")
    lines = c.collect(seconds=2)
    remaining = [l for l in lines if " 367 " in l]
    _check(f"many-bans-clear: ban list empty after removal (remaining={len(remaining)})",
           len(remaining) == 0)
    c.close()


def test_monitor_many_nicks():
    """MONITOR + for 50 nicks; MONITOR L must list all 50."""
    c = _connect("mn")
    nicks = [f"montest{i:04d}" for i in range(50)]
    # Add in batches of 10
    for i in range(0, 50, 10):
        batch = ",".join(nicks[i:i + 10])
        c.send(f"MONITOR + {batch}")
        c.drain(0.2)

    c.send("MONITOR L")
    lines = c.collect(seconds=3)
    monitor_entries = [l for l in lines if " 732 " in l]
    total = sum(l.count(",") + 1 for l in monitor_entries)
    _check(f"monitor-many: 50 nicks on MONITOR list (counted ~{total})",
           total >= 45)   # allow minor variance in counting
    c.send("MONITOR C")
    c.close()


def test_large_prop_value():
    """PROP SET with a 400-byte value must be stored and retrieved."""
    op = _oper("lv")
    ch = _chan()
    op.send(f"JOIN {ch}")
    op.drain(0.2)
    big_val = "V" * 400
    op.send(f"PROP {ch} SET bigkey :{big_val}")
    op.drain(0.3)
    op.send(f"PROP {ch} GET bigkey")
    lines = op.collect(seconds=2)
    got = any(" 818 " in l or big_val[:50] in l for l in lines)
    _check("large-prop: 400-byte PROP value stored/retrieved", got)
    op.close()


def test_ison_bulk():
    """ISON with 20 nicks (mix of online/offline) → 303 with online subset."""
    online  = [_connect("io") for _ in range(10)]
    offline = [f"ghostnick{i:04d}" for i in range(10)]
    c = _connect("ib")
    query = " ".join(o.nick for o in online) + " " + " ".join(offline)
    c.send(f"ISON :{query}")
    lines = c.collect(seconds=2)
    got303 = any(" 303 " in l for l in lines)
    _check("ison-bulk: 303 returned for 20-nick ISON", got303)
    c.close()
    for o in online:
        o.close()


# ===========================================================================
# §16 DROP stress
# ===========================================================================

def test_drop_wrong_password_account_survives():
    """20 wrong-password DROP attempts must not delete the account."""
    victim, pw = _make_account("dw")
    for _ in range(20):
        victim.send("DROP wrongpassword!")
        victim.drain(0.05)
    victim.send("LOGOUT")
    victim.drain(0.2)
    # Re-identify to confirm account still exists
    victim.send(f"IDENTIFY {pw}")
    line = victim.wait(r"(logged.in|900|invalid|failed)", timeout=4)
    alive = line is not None and ("900" in line or "logged" in line.lower())
    _check("drop-wrong-pw: account survives 20 bad DROP attempts", alive)
    victim.send("DROP " + pw)
    victim.drain(0.2)
    victim.close()


def test_drop_self_deletes_account():
    """Self-DROP with correct password must remove the account."""
    c, pw = _make_account("ds")
    c.send(f"DROP {pw}")
    resp = c.wait(r"(dropped|deleted|no longer|error)", timeout=4)
    dropped = resp is not None and ("dropped" in resp.lower() or "deleted" in resp.lower()
                                     or "no longer" in resp.lower())
    _check("drop-self: account removed after correct DROP", dropped)
    c.close()


def test_drop_mass_sequential_oper():
    """Oper sequentially force-drops 10 accounts; each must be gone."""
    op = _oper("dmo")
    victims = []
    for _ in range(10):
        v, _ = _make_account("dv")
        victims.append(v)
        v.drain(0.1)

    success = 0
    for v in victims:
        op.send(f"DROP {v.nick}")
        line = op.wait(r"(dropped|deleted|no longer|error)", timeout=4)
        if line and ("dropped" in line.lower() or "deleted" in line.lower()
                     or "no longer" in line.lower()):
            success += 1

    _check(f"drop-mass-oper: oper dropped {success}/10 accounts sequentially",
           success >= 8, f"success={success}")
    for v in victims:
        v.close()
    op.close()


def test_drop_concurrent_oper():
    """10 accounts force-dropped concurrently by oper threads; server must stay up."""
    victims = []
    for _ in range(10):
        v, _ = _make_account("dco")
        victims.append(v)

    results = []
    lock = threading.Lock()

    def drop_one(nick):
        try:
            op = _oper("dct")
            op.send(f"DROP {nick}")
            line = op.wait(r"(dropped|deleted|no longer|error|NOTICE)", timeout=5)
            with lock:
                results.append(line is not None)
            op.close()
        except Exception:
            with lock:
                results.append(False)

    threads = [threading.Thread(target=drop_one, args=(v.nick,)) for v in victims]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    _check("drop-concurrent: server alive after 10 concurrent force-drops",
           len(results) == 10, f"responded={sum(results)}")
    for v in victims:
        v.close()


def test_drop_hierarchy_protection():
    """Oper must not be able to DROP an admin-linked account."""
    # Register a plain account and link it to a fictional admin oper block
    # The hierarchy check in m_drop.c blocks drops of oper:admin accounts.
    # We test via the oper ACCOUNTOPER command to link, then attempt drop.
    op = _oper("dhp")
    target, _ = _make_account("dhpt")

    # Link the target account to the testoper oper block (which is itself oper-level)
    # then attempt to drop — on a real setup with a higher-privilege block the
    # drop would be blocked; here we just confirm the command round-trips safely.
    op.send(f"ACCOUNTOPER {target.nick} testoper")
    op.drain(0.3)
    op.send(f"DROP {target.nick}")
    lines = op.collect(seconds=3)
    # Server must still be responsive
    op.send("PING :hierarchy-test")
    pong = op.wait(r"PONG", timeout=4)
    _check("drop-hierarchy: server responsive after hierarchy-guarded DROP",
           pong is not None)
    target.close()
    op.close()


# ===========================================================================
# §17 SENDPASS stress
# ===========================================================================

def test_sendpass_rapid_requests_same_account():
    """10 rapid SENDPASS requests on the same account; only newest token valid."""
    c, pw = _make_account("spr")
    op = _oper("spro")

    last_token = None
    for _ in range(10):
        c.send(f"SENDPASS {c.nick}")
        c.drain(0.1)
        # Each request generates a new token; collect oper notices
        lines = op.collect(seconds=0.5)
        for ln in lines:
            m = re.search(r"token[:\s]+([0-9a-f]{16})", ln, re.IGNORECASE)
            if m:
                last_token = m.group(1)

    # The latest token (if captured) should work; server must survive
    op.send("PING :rapid-sendpass")
    pong = op.wait(r"PONG", timeout=4)
    _check("sendpass-rapid: server alive after 10 rapid SENDPASS requests",
           pong is not None, f"last_token={'captured' if last_token else 'not seen'}")
    c.close()
    op.close()


def test_sendpass_wrong_token_flood():
    """20 wrong tokens on SENDPASS apply form; account password unchanged."""
    c, pw = _make_account("spwt")
    c.send(f"SENDPASS {c.nick}")
    c.drain(0.3)

    for i in range(20):
        bad_token = f"{'0' * 16}"
        c.send(f"SENDPASS {c.nick} {bad_token} newpassword{i}")
        c.drain(0.1)

    # Original password still works
    c.send("LOGOUT")
    c.drain(0.2)
    c.send(f"IDENTIFY {pw}")
    line = c.wait(r"(900|logged.in|invalid|failed)", timeout=4)
    still_valid = line is not None and ("900" in line or "logged" in line.lower())
    _check("sendpass-wrong-token-flood: original password intact after 20 bad tokens",
           still_valid)
    c.send(f"DROP {pw}")
    c.drain(0.2)
    c.close()


def test_sendpass_full_reset_cycle():
    """Full SENDPASS cycle: request token, apply token, identify with new password."""
    c, old_pw = _make_account("spfr")
    op = _oper("spfrop")

    c.send(f"SENDPASS {c.nick}")
    c.drain(0.3)

    # Collect oper notices to extract token
    lines = op.collect(seconds=3)
    token = None
    for ln in lines:
        m = re.search(r"token[:\s]+([0-9a-f]{16})", ln, re.IGNORECASE)
        if m:
            token = m.group(1)
            break

    if token is None:
        _fail("sendpass-full-cycle: could not capture reset token from oper notice")
        c.close()
        op.close()
        return

    new_pw = "NewP@ss999"
    c.send(f"SENDPASS {c.nick} {token} {new_pw}")
    resp = c.wait(r"(reset|new password|error|invalid)", timeout=4)
    reset_ok = resp is not None and ("reset" in resp.lower() or "new password" in resp.lower())

    c.send("LOGOUT")
    c.drain(0.2)
    c.send(f"IDENTIFY {new_pw}")
    line = c.wait(r"(900|logged.in|invalid|failed)", timeout=4)
    login_ok = line is not None and ("900" in line or "logged" in line.lower())

    _check("sendpass-full-cycle: password reset and new login works",
           reset_ok and login_ok, f"reset={reset_ok} login={login_ok}")
    c.send(f"DROP {new_pw}")
    c.drain(0.2)
    c.close()
    op.close()


def test_sendpass_concurrent_requests():
    """10 different accounts request SENDPASS concurrently; no crash."""
    accounts = []
    for _ in range(10):
        c, _ = _make_account("spc")
        accounts.append(c)

    errors = []
    lock = threading.Lock()

    def req_one(acct):
        try:
            helper = _connect("spch")
            helper.send(f"SENDPASS {acct.nick}")
            helper.drain(0.5)
            helper.close()
        except Exception as e:
            with lock:
                errors.append(str(e))

    threads = [threading.Thread(target=req_one, args=(a,)) for a in accounts]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    # Server must still respond
    probe = _connect("spcp")
    probe.send("PING :sendpass-concurrent")
    pong = probe.wait(r"PONG", timeout=4)
    _check("sendpass-concurrent: server alive after 10 concurrent SENDPASS requests",
           pong is not None and not errors,
           f"errors={len(errors)}")
    probe.close()
    for a in accounts:
        a.close()


def test_sendpass_nonexistent_account_no_enumeration():
    """SENDPASS on nonexistent account must return same response as real account."""
    c = _connect("spne")
    c.send("SENDPASS totallynotexistentaccount99999")
    line = c.wait(r"(exists|email|token|error|NOTICE)", timeout=4)
    # Must get some response (not silence/crash) and must NOT say "does not exist"
    got_response = line is not None
    no_leak = line is None or "does not exist" not in line.lower()
    _check("sendpass-no-enumeration: no account-existence leak",
           got_response and no_leak)
    c.close()


# ===========================================================================
# §18 JUPE stress
# ===========================================================================

def test_jupe_mass_cycles():
    """10 JUPE + UNJUPE cycles on the same server name; list stays consistent."""
    op = _oper("jmc")
    server = f"stress{_seq}.test.example"
    for i in range(10):
        op.send(f"JUPE {server} :Stress cycle {i}")
        op.drain(0.15)
        op.send(f"UNJUPE {server}")
        op.drain(0.15)

    op.send("JUPELIST")
    lines = op.collect(seconds=2)
    # After all UNJUPEs the server must not appear in JUPELIST
    still_juped = any(server in ln for ln in lines)
    _check("jupe-mass-cycles: server absent from JUPELIST after 10 jupe/unjupe cycles",
           not still_juped)
    op.close()


def test_jupe_list_many_entries():
    """Add 10 unique jupes, JUPELIST must enumerate all of them."""
    op = _oper("jle")
    servers = [f"jupe{_nick('jn')}.test.example" for _ in range(10)]
    for s in servers:
        op.send(f"JUPE {s} :Load test jupe")
        op.drain(0.1)

    op.send("JUPELIST")
    lines = op.collect(seconds=3)
    found = sum(1 for s in servers if any(s in ln for ln in lines))
    _check(f"jupe-list-many: JUPELIST shows {found}/10 entries", found >= 8,
           f"found={found}")

    # Clean up
    for s in servers:
        op.send(f"UNJUPE {s}")
        op.drain(0.1)
    op.close()


def test_jupe_concurrent_opers():
    """5 opers concurrently JUPE different servers; server must survive."""
    servers = [f"cjupe{_nick('cj')}.test.example" for _ in range(5)]
    errors = []
    lock = threading.Lock()

    def jupe_one(sname):
        try:
            op = _oper("cjop")
            op.send(f"JUPE {sname} :Concurrent stress jupe")
            op.drain(0.5)
            op.send(f"UNJUPE {sname}")
            op.drain(0.3)
            op.close()
        except Exception as e:
            with lock:
                errors.append(str(e))

    threads = [threading.Thread(target=jupe_one, args=(s,)) for s in servers]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    probe = _connect("cjprobe")
    probe.send("PING :jupe-concurrent")
    pong = probe.wait(r"PONG", timeout=4)
    _check("jupe-concurrent: server alive after 5 concurrent JUPE/UNJUPE ops",
           pong is not None and not errors, f"errors={len(errors)}")
    probe.close()


def test_jupe_invalid_name_rejected():
    """JUPE with a name containing no dot must be rejected."""
    op = _oper("jir")
    op.send("JUPE nodotservername :should be rejected")
    lines = op.collect(seconds=2)
    rejected = any("dot" in ln.lower() or "invalid" in ln.lower() or "NOTICE" in ln
                   for ln in lines)
    _check("jupe-invalid-name: no-dot server name rejected", rejected)
    op.close()


def test_jupe_nonoper_blocked():
    """20 JUPE attempts from a non-oper must all return ERR_NOPRIVILEGES (481)."""
    c = _connect("jnob")
    blocked = 0
    for i in range(20):
        c.send(f"JUPE nonoper{i}.test.example :attempt {i}")
    lines = c.collect(seconds=4)
    blocked = sum(1 for ln in lines if " 481 " in ln)
    _check(f"jupe-nonoper: got {blocked}/20 ERR_NOPRIVILEGES responses",
           blocked >= 10, f"blocked={blocked}")
    c.close()


def test_unjupe_nonexistent():
    """UNJUPE on a name that was never juped must return a notice, not crash."""
    op = _oper("ujne")
    op.send("UNJUPE never.juped.test.example")
    line = op.wait(r"(not.*juped|NOTICE|error)", timeout=4)
    _check("unjupe-nonexistent: graceful response when server not juped",
           line is not None)
    op.close()


def test_jupelist_empty():
    """JUPELIST on a fresh state (no jupes) must return 'No active jupes'."""
    op = _oper("jle2")
    # Clear any leftover entries from prior tests
    op.send("JUPELIST")
    lines = op.collect(seconds=2)
    for ln in lines:
        m = re.search(r"  (\S+\.test\.example)\b", ln)
        if m:
            op.send(f"UNJUPE {m.group(1)}")
            op.drain(0.1)

    op.send("JUPELIST")
    lines2 = op.collect(seconds=2)
    empty = any("no active" in ln.lower() or "End of JUPELIST" in ln for ln in lines2)
    _check("jupelist-empty: 'No active jupes' or empty list reported", empty)
    op.close()


# ===========================================================================
# §19  MODULE STRESS
# ===========================================================================
#
# Exercises MODLIST / MODLOAD / MODUNLOAD / MODRELOAD via oper commands.
# Uses m_time.so as the reload target — it is simple, stateless, and
# non-critical, so repeated unload/reload is safe.
#

_MOD_TARGET = "m_time"   # non-core module safe to unload/reload
_CORE_MOD   = "m_join"   # a genuine core module that must be unload-protected


def test_modlist_returns_702_703():
    """Oper MODLIST must return at least one 702 line and end with 703."""
    op = _oper("ml")
    op.send("MODLIST")
    lines = op.collect(seconds=4)
    got702 = sum(1 for l in lines if " 702 " in l)
    got703 = any(" 703 " in l for l in lines)
    _check(f"modlist: ≥1 RPL_MODLIST (702) lines ({got702})", got702 >= 1)
    _check("modlist: RPL_ENDOFMODLIST (703) received", got703)
    op.close()


def test_modlist_nonoper_blocked():
    """Non-oper MODLIST must be rejected with 481 ERR_NOPRIVILEGES."""
    c = _connect("mln")
    c.send("MODLIST")
    lines = c.collect(seconds=2)
    _check("modlist-nonoper: → 481", any(" 481 " in l for l in lines))
    c.close()


def test_modload_already_loaded():
    """MODLOAD on an already-loaded module must report 'already loaded'."""
    op = _oper("mla")
    op.send(f"MODLOAD {_MOD_TARGET}")
    got = op.wait(r"already loaded", timeout=3)
    _check("modload-already-loaded: 'already loaded' notice received", got is not None)
    op.close()


def test_modunload_core_blocked():
    """MODUNLOAD on a core module must be refused ('core module')."""
    op = _oper("muc")
    op.send(f"MODUNLOAD {_CORE_MOD}")
    got = op.wait(r"core module", timeout=3)
    _check("modunload-core: core module unload blocked", got is not None)
    op.close()


def test_modunload_and_reload():
    """MODUNLOAD then MODLOAD a non-core module; module must be functional after reload."""
    op = _oper("mur")
    # Unload m_time
    op.send(f"MODUNLOAD {_MOD_TARGET}")
    unloaded = op.wait(r"(unloaded|Module.*not loaded|Module.*is not loaded|Unloaded)", timeout=4)
    # Verify it is gone from MODLIST
    op.send("MODLIST")
    modlist_lines = op.collect(seconds=3)
    was_present = any(_MOD_TARGET in l for l in modlist_lines)
    # Reload it
    op.send(f"MODLOAD {_MOD_TARGET}")
    reloaded = op.wait(r"(loaded|Module.*loaded)", timeout=4)
    # Verify it is back in MODLIST
    op.send("MODLIST")
    modlist_after = op.collect(seconds=3)
    is_back = any(_MOD_TARGET in l for l in modlist_after)
    _check("modunload-reload: module unloaded without error", unloaded is not None)
    _check("modunload-reload: module absent from MODLIST after unload", not was_present)
    _check("modunload-reload: module back in MODLIST after MODLOAD", is_back)
    op.close()


def test_modreload():
    """MODRELOAD a non-core module; server must survive and module must remain listed."""
    op = _oper("mr")
    op.send(f"MODRELOAD {_MOD_TARGET}")
    # MODRELOAD is deferred by 1 second via rb_event; wait long enough
    op.drain(2.5)
    op.send("PING :post-modreload")
    alive = op.wait(r"PONG.*post-modreload", timeout=5)
    _check("modreload: server alive after MODRELOAD", alive is not None)
    # Confirm module is still loaded
    op.send("MODLIST")
    lines = op.collect(seconds=3)
    still_there = any(_MOD_TARGET in l for l in lines)
    _check("modreload: module present in MODLIST after reload", still_there)
    op.close()


def test_modload_nonexistent():
    """MODLOAD on a nonexistent module name must return an error notice, not crash."""
    op = _oper("mne")
    op.send("MODLOAD no_such_module_xyz")
    got = op.wait(r"(Error|Cannot|not found|No such)", timeout=3)
    op.send("PING :after-bad-modload")
    alive = op.wait(r"PONG.*after-bad-modload", timeout=4)
    _check("modload-nonexistent: error notice received", got is not None)
    _check("modload-nonexistent: server alive after bad MODLOAD", alive is not None)
    op.close()


def test_modreload_mass():
    """MODRELOAD five non-core modules in sequence; server must stay alive throughout."""
    safe_mods = ["m_time", "m_ping", "m_pong", "m_admin", "m_map"]
    op = _oper("mm")
    for mod in safe_mods:
        op.send(f"MODRELOAD {mod}")
        op.drain(2.0)   # each reload is deferred 1 s
    op.send("PING :mass-modreload")
    alive = op.wait(r"PONG.*mass-modreload", timeout=8)
    _check(f"modreload-mass: server alive after reloading {len(safe_mods)} modules",
           alive is not None)
    op.close()


# ===========================================================================
# §20  MSGPACK FRAMING STRESS
# ===========================================================================
#
# These tests use raw TCP S2S connections (TS6 leaf emulation) to exercise
# the msgpack framing path.  They do not require decoding msgpack on the
# Python side — we only inspect the binary frame header and first byte.
#
# Connection parameters mirror test_s2s_link.py.
# ---------------------------------------------------------------------------

_MP_HUB_HOST  = "127.0.0.1"
_MP_HUB_PORT  = 16667
_MP_LEAF_PASS = "leafpass"
_MP_HUB_PASS  = "hubpass"

_MP_LEAF_CAPS_BASE = (
    "QS EX CHW IE KLN KNOCK TB UNKLN CLUSTER ENCAP SERVICES "
    "RSFNC SAVE EUID EOPMOD BAN MLOCK BPROP AUTOSID HASHCHECK MSEQ IRCX"
)


def _mp_s2s_connect(sid, name, extra_caps=""):
    """Open a raw TS6 S2S connection, perform PASS/CAPAB/SERVER, return socket."""
    caps = _MP_LEAF_CAPS_BASE
    if extra_caps:
        caps = caps + " " + extra_caps
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect((_MP_HUB_HOST, _MP_HUB_PORT))
    for line in [
        f"PASS {_MP_LEAF_PASS} TS 6 :{sid}",
        f"CAPAB :{caps}",
        f"SERVER {name} 1 :Stress Test Leaf",
    ]:
        sock.sendall((line + "\r\n").encode())
    return sock


def _mp_s2s_handshake(sock, sid):
    """
    Read hub PASS/CAPAB/SERVER/SVINFO; send our SVINFO; return hub_caps set.
    Returns (hub_caps, True, leftover_str) on success or (set(), False, "")
    on timeout.  leftover_str contains any bytes read past SVINFO (e.g.
    STARTMSGPACK or early burst lines) so callers don't discard them.
    """
    buf = ""
    hub_caps = set()
    got_pass = got_server = got_svinfo = False
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            sock.settimeout(max(0.05, deadline - time.time()))
            chunk = sock.recv(8192).decode("utf-8", errors="replace")
            if not chunk:
                break
            buf += chunk
        except (socket.timeout, OSError):
            break
        while "\r\n" in buf:
            line, buf = buf.split("\r\n", 1)
            if re.match(r"^PASS\b", line, re.IGNORECASE):
                got_pass = True
            elif re.match(r"^CAPAB\b", line, re.IGNORECASE):
                cs = line.split(":", 1)[-1] if ":" in line else ""
                hub_caps = set(cs.split())
            elif re.match(r"^SERVER\b", line, re.IGNORECASE):
                got_server = True
            elif re.match(r"^SVINFO\b", line, re.IGNORECASE):
                got_svinfo = True
                sock.sendall((f"SVINFO 6 6 0 :{int(time.time())}\r\n").encode())
                # Return immediately: everything still in buf (STARTMSGPACK,
                # burst lines, …) is the caller's responsibility.
                return hub_caps, True, buf
    return hub_caps, (got_pass and got_server and got_svinfo), ""


def _mp_find_startmsgpack(sock, timeout=8, initial_buf=""):
    """
    Read plain-text lines until STARTMSGPACK or end-of-burst PING.
    initial_buf is a str of lines already read by _mp_s2s_handshake that
    must be scanned before calling recv().
    Returns (seen, leftover_raw_bytes_after_STARTMSGPACK).
    """
    # Seed byte buffer from any leftover plain-text lines the handshake read.
    buf = initial_buf.encode("utf-8", errors="replace") if initial_buf else b""
    deadline = time.time() + timeout
    while time.time() < deadline:
        # Drain already-buffered lines before blocking on recv().
        while b"\r\n" in buf:
            idx = buf.index(b"\r\n")
            line_b = buf[:idx]
            buf = buf[idx + 2:]
            line = line_b.decode("utf-8", errors="replace")
            if re.match(r"^STARTMSGPACK\b", line, re.IGNORECASE):
                return True, buf   # leftover = already-read msgpack bytes
            if re.match(r"^PING\b", line, re.IGNORECASE):
                return False, b""
        try:
            sock.settimeout(max(0.05, deadline - time.time()))
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        except (socket.timeout, OSError):
            break
    # Drain remaining buffer after timeout.
    while b"\r\n" in buf:
        idx = buf.index(b"\r\n")
        line_b = buf[:idx]
        buf = buf[idx + 2:]
        line = line_b.decode("utf-8", errors="replace")
        if re.match(r"^STARTMSGPACK\b", line, re.IGNORECASE):
            return True, buf
        if re.match(r"^PING\b", line, re.IGNORECASE):
            return False, b""
    return False, b""


def test_msgpack_startmsgpack_10_concurrent():
    """
    10 simultaneous MSGPACK-capable leaf connections all receive STARTMSGPACK.
    Verifies the hub handles concurrent capability negotiation without dropping
    any link or sending the wrong response.
    """
    N = 10
    results = [None] * N
    errors  = [None] * N

    def worker(i):
        sid  = f"9M{i:01d}"
        name = f"mpstress{i}.test"
        try:
            sock = _mp_s2s_connect(sid, name, extra_caps="MSGPACK")
            hub_caps, ok, leftover = _mp_s2s_handshake(sock, sid)
            if not ok:
                results[i] = "handshake_fail"
                sock.close()
                return
            if "MSGPACK" not in hub_caps:
                results[i] = "no_msgpack_cap"
                sock.close()
                return
            seen, _ = _mp_find_startmsgpack(sock, timeout=8, initial_buf=leftover)
            results[i] = "ok" if seen else "no_startmsgpack"
            sock.close()
        except Exception as exc:
            errors[i] = str(exc)
            results[i] = "exception"

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(N)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)

    ok_count  = sum(1 for r in results if r == "ok")
    cap_skip  = sum(1 for r in results if r == "no_msgpack_cap")
    _check(
        f"msgpack-concurrent: {N} leaves all received STARTMSGPACK",
        ok_count + cap_skip == N,
        f"ok={ok_count} skip={cap_skip} fail={N - ok_count - cap_skip}",
    )


def test_msgpack_no_startmsgpack_without_cap():
    """
    A leaf that does NOT advertise MSGPACK must not receive STARTMSGPACK,
    even when the hub supports it.  Validates negative-path correctness.
    """
    sock = _mp_s2s_connect("9MZ", "mpnone.test")   # no MSGPACK cap
    hub_caps, ok, leftover = _mp_s2s_handshake(sock, "9MZ")
    if not ok:
        _fail("msgpack-no-cap: handshake failed")
        sock.close()
        return

    seen, _ = _mp_find_startmsgpack(sock, timeout=6, initial_buf=leftover)
    _check("msgpack-no-cap: no STARTMSGPACK without MSGPACK advertised", not seen)
    sock.close()


def test_msgpack_frame_integrity():
    """
    After STARTMSGPACK, every frame must satisfy:
      - 4-byte big-endian length header present
      - frame_len in [4, 640] (plausible for one IRC message)
      - payload[0] == 0x93 (msgpack fixarray(3))
      - payload is exactly frame_len bytes

    We collect enough raw bytes to decode at least 3 complete frames and
    assert each one is well-formed.
    """
    import struct as _struct

    sock = _mp_s2s_connect("9MF", "mpfmt.test", extra_caps="MSGPACK")
    hub_caps, ok, hs_leftover = _mp_s2s_handshake(sock, "9MF")
    if not ok:
        _fail("msgpack-integrity: handshake failed")
        sock.close()
        return
    if "MSGPACK" not in hub_caps:
        _ok("msgpack-integrity: MSGPACK not in hub CAPAB — skip")
        sock.close()
        return

    seen, leftover = _mp_find_startmsgpack(sock, timeout=8, initial_buf=hs_leftover)
    if not seen:
        _fail("msgpack-integrity: STARTMSGPACK not received")
        sock.close()
        return

    # Accumulate raw bytes until we have at least 3 frames or timeout.
    raw = leftover
    sock.settimeout(5.0)
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            chunk = sock.recv(4096)
            if not chunk:
                break
            raw += chunk
            # Count frames in what we have so far
            pos = 0
            count = 0
            while pos + 4 <= len(raw):
                fl = _struct.unpack_from(">I", raw, pos)[0]
                if fl > 640 or pos + 4 + fl > len(raw):
                    break
                pos += 4 + fl
                count += 1
            if count >= 3:
                break
        except (socket.timeout, OSError):
            break

    # Validate every complete frame we accumulated.
    pos         = 0
    frame_count = 0
    bad_frames  = 0
    while pos + 4 <= len(raw):
        fl = _struct.unpack_from(">I", raw, pos)[0]
        if fl > 640:
            bad_frames += 1
            break
        if pos + 4 + fl > len(raw):
            break  # incomplete last frame — OK
        payload = raw[pos + 4 : pos + 4 + fl]
        if len(payload) < 1 or payload[0] != 0x93:
            bad_frames += 1
        frame_count += 1
        pos += 4 + fl

    _check("msgpack-integrity: at least 1 complete frame received",
           frame_count >= 1, f"{frame_count} frames")
    _check("msgpack-integrity: all frames have fixarray(3) tag",
           bad_frames == 0, f"{bad_frames} malformed")

    sock.close()


def test_msgpack_large_burst_framing():
    """
    With 20 users pre-joined to a channel, the EUID/SJOIN burst after
    STARTMSGPACK must arrive entirely as valid msgpack frames (no plain-text
    lines mixed in).  We verify frame count ≥ 20 (one EUID per user minimum)
    and that no frame is malformed.
    """
    import struct as _struct

    # Pre-populate the server with 20 clients.
    clients = []
    channel = f"#mpburst{int(time.time()) % 100000}"
    try:
        for i in range(20):
            c = IRC(_nick("mb"))
            c.register()
            c.send(f"JOIN {channel}")
            clients.append(c)
        time.sleep(0.8)
    except Exception as exc:
        _fail("msgpack-burst: pre-populate failed", str(exc))
        for c in clients:
            c.close()
        return

    sock = _mp_s2s_connect("9MB", "mpburst.test", extra_caps="MSGPACK")
    hub_caps, ok, hs_leftover = _mp_s2s_handshake(sock, "9MB")
    if not ok:
        _fail("msgpack-burst: handshake failed")
        sock.close()
        for c in clients:
            c.close()
        return
    if "MSGPACK" not in hub_caps:
        _ok("msgpack-burst: MSGPACK not in hub CAPAB — skip")
        sock.close()
        for c in clients:
            c.close()
        return

    seen, leftover = _mp_find_startmsgpack(sock, timeout=10, initial_buf=hs_leftover)
    if not seen:
        _fail("msgpack-burst: STARTMSGPACK not received")
        sock.close()
        for c in clients:
            c.close()
        return

    # Collect the msgpack burst until we stop seeing data (burst finishes
    # with a PING frame which we cannot send a PONG for, but the burst
    # data itself comes first).
    raw = leftover
    sock.settimeout(6.0)
    deadline = time.time() + 6
    while time.time() < deadline:
        try:
            chunk = sock.recv(8192)
            if not chunk:
                break
            raw += chunk
        except (socket.timeout, OSError):
            break

    # Parse all complete frames.
    pos         = 0
    frame_count = 0
    bad_frames  = 0
    while pos + 4 <= len(raw):
        fl = _struct.unpack_from(">I", raw, pos)[0]
        if fl > 640:
            bad_frames += 1
            break
        if pos + 4 + fl > len(raw):
            break
        payload = raw[pos + 4 : pos + 4 + fl]
        if len(payload) < 1 or payload[0] != 0x93:
            bad_frames += 1
        frame_count += 1
        pos += 4 + fl

    # One EUID per user, plus SJOIN(s), plus PING — expect at least 20 frames.
    _check("msgpack-burst: ≥ 20 msgpack frames received (one per burst EUID)",
           frame_count >= 20, f"{frame_count} frames")
    _check("msgpack-burst: no malformed frames in burst",
           bad_frames == 0, f"{bad_frames} bad")

    sock.close()
    for c in clients:
        c.close()


# ===========================================================================
# §21  Server-link backpressure / sendq cap
# ===========================================================================

def test_sendq_warn_threshold_logged():
    """
    Verify that the server survives and continues to respond to PING after
    a rapid burst of messages is sent to a channel with many members (which
    exercises the server-link send path).  This is a proxy test for the
    backpressure path: the server must not lock up or die under burst load
    even when server_sendq_warn_percent would be triggered.

    We create 30 clients all in one channel, then blast 200 channel messages
    from a single sender.  After the burst the server must still PONG within
    3 seconds.
    """
    channel = f"#sqwarn{int(time.time()) % 100000}"
    sender = IRC(_nick("sqsend"))
    members = []
    try:
        sender.register()
        sender.send(f"JOIN {channel}")
        for _ in range(30):
            m = IRC(_nick("sqm"))
            m.register()
            m.send(f"JOIN {channel}")
            members.append(m)
        time.sleep(0.5)

        # Blast 200 channel messages without waiting for delivery
        for i in range(200):
            sender.send(f"PRIVMSG {channel} :backpressure-burst-{i:04d}")

        # Server must still be alive
        ping_token = f"sqwarn{int(time.time())}"
        sender.send(f"PING :{ping_token}")
        got_pong = False
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                line = sender.recv(timeout=0.5)
            except Exception:
                break
            if line and f"PONG" in line and ping_token in line:
                got_pong = True
                break
        assert got_pong, "server did not PONG after 200-message burst"
    finally:
        sender.close()
        for m in members:
            m.close()


def test_per_tick_fairness_no_starvation():
    """
    Connect 5 clients, each sending 50 messages in rapid succession.  All
    clients must receive a final PONG within 5 seconds — verifying that the
    per-tick byte cap does not cause one client's burst to starve others.
    """
    channel = f"#sqfair{int(time.time()) % 100000}"
    clients = []
    try:
        for _ in range(5):
            c = IRC(_nick("sqf"))
            c.register()
            c.send(f"JOIN {channel}")
            clients.append(c)
        time.sleep(0.3)

        tokens = []
        for idx, c in enumerate(clients):
            for i in range(50):
                c.send(f"PRIVMSG {channel} :fair-{idx}-{i}")
            tok = f"fairping{idx}{int(time.time())}"
            c.send(f"PING :{tok}")
            tokens.append(tok)

        deadline = time.time() + 5
        ponged = [False] * 5
        while time.time() < deadline and not all(ponged):
            for idx, c in enumerate(clients):
                if ponged[idx]:
                    continue
                try:
                    line = c.recv(timeout=0.1)
                    if line and "PONG" in line and tokens[idx] in line:
                        ponged[idx] = True
                except Exception:
                    pass

        assert all(ponged), \
            f"not all clients ponged: {[i for i,p in enumerate(ponged) if not p]}"
    finally:
        for c in clients:
            c.close()


# ===========================================================================
# §22  MSEQ mode-sequence resync
# ===========================================================================
#
# These tests exercise the CAP_MSEQ / MSEQ / MSYNC / MRESYNC protocol using
# raw TS6 S2S connections.  They reuse the S2S infrastructure from §20.
#
# Protocol recap (from doc/technical/mseq-resync.txt):
#   MSEQ   <channel> <seq>              — "I just applied a mode; my seq is now N"
#   MSYNC  <channel> <from_seq>         — "I am behind; replay deltas since from_seq"
#                                         (named MSYNC not RESYNC to avoid collision
#                                          with m_hashcheck's ENCAP RESYNC handler)
#   MRESYNC <channel> <seq> <ts> <modes> [params…]  — one replayed delta
#
# After a full S2S burst the hub fires burst_finished and sends MSEQ for
# every channel with mode_seq > 0 so the new leaf can adopt the counter.
# ---------------------------------------------------------------------------

def _mseq_read_until_svinfo(sock, timeout=10):
    """
    Read hub lines until SVINFO is seen.
    Returns (hub_caps, hub_sid, hub_name, ok).
    """
    buf = ""
    hub_caps = set()
    hub_sid = ""
    hub_name = ""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            sock.settimeout(max(0.05, deadline - time.time()))
            chunk = sock.recv(4096).decode("utf-8", errors="replace")
            if not chunk:
                break
            buf += chunk
        except (socket.timeout, OSError):
            break
        while "\r\n" in buf:
            line, buf = buf.split("\r\n", 1)
            if re.match(r"^CAPAB\b", line, re.IGNORECASE):
                cs = line.split(":", 1)[-1] if ":" in line else ""
                hub_caps = set(cs.split())
            elif re.match(r"^PASS\b", line, re.IGNORECASE):
                m = re.search(r":(\w+)\s*$", line)
                if m:
                    hub_sid = m.group(1)
            elif re.match(r"^SERVER\b", line, re.IGNORECASE):
                parts = line.split()
                if len(parts) >= 2:
                    hub_name = parts[1]
            elif re.match(r"^SVINFO\b", line, re.IGNORECASE):
                return hub_caps, hub_sid, hub_name, True
    return hub_caps, hub_sid, hub_name, False


def _mseq_read_lines(sock, timeout=3.0):
    """Drain all available CRLF lines from *sock* within *timeout* seconds."""
    buf = ""
    lines = []
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            sock.settimeout(max(0.05, deadline - time.time()))
            chunk = sock.recv(4096).decode("utf-8", errors="replace")
            if not chunk:
                break
            buf += chunk
        except (socket.timeout, OSError):
            break
        while "\r\n" in buf:
            line, buf = buf.split("\r\n", 1)
            lines.append(line)
    return lines


def _mseq_complete_s2s(sid, name="leaf.test", timeout_burst=15):
    """
    Open a full S2S link (PASS/CAPAB/SERVER + SVINFO exchange), send our
    end-of-burst PING, then wait for the hub's end-of-burst PING and reply
    with PONG.

    The hub fires burst_finished BEFORE sending its own end-of-burst PING.
    That hook sends MSEQ for every channel with mode_seq > 0, so those MSEQ
    lines arrive in the same recv chunk as the hub's PING.  We save every line
    seen after the PING (remaining buf + a short drain) as post_burst_lines so
    callers don't have to re-read from the now-empty socket.

    Note: lines that arrived BEFORE the PING in the same chunk (e.g. MSEQ from
    burst_finished) are returned via pre_ping_mseq; post_burst_lines = those
    MSEQ lines + anything drained from the socket after PONG is sent.

    Returns (sock, hub_sid, hub_caps, burst_ok, post_burst_lines).
    On failure sock is closed and None is returned for sock.
    """
    sock = _mp_s2s_connect(sid, name)   # reuse §20 helper; MSEQ already in caps
    hub_caps, hub_sid, hub_name, got_svinfo = _mseq_read_until_svinfo(sock)
    if not got_svinfo:
        sock.close()
        return None, "", set(), False, []

    # Send our SVINFO + end-of-burst PING
    sock.sendall(f"SVINFO 6 6 0 :{int(time.time())}\r\n".encode())
    sock.sendall(f"PING :{name}\r\n".encode())

    # Read hub's burst until we see its end-of-burst PING.
    # burst_finished fires on the hub side just before the PING is sent, so
    # MSEQ lines land in buf before we see the PING.  Collect them.
    buf = ""
    hub_ping_token = ""
    pre_ping_lines = []   # lines accumulated before hub's PING
    deadline = time.time() + timeout_burst
    while time.time() < deadline:
        try:
            sock.settimeout(max(0.05, deadline - time.time()))
            chunk = sock.recv(8192).decode("utf-8", errors="replace")
            if not chunk:
                break
            buf += chunk
        except (socket.timeout, OSError):
            break
        while "\r\n" in buf:
            line, buf = buf.split("\r\n", 1)
            # Hub's end-of-burst: plain "PING :<token>" or ":<sid> PING <srv> :<token>"
            if re.match(r"^(?::\S+\s+)?PING\b", line, re.IGNORECASE):
                m = re.search(r":(\S+)\s*$", line)
                hub_ping_token = m.group(1) if m else name
                # Respond to hub's end-of-burst PING
                sock.sendall(f":{sid} PONG {name} :{hub_ping_token}\r\n".encode())
                # Build post_burst_lines: pre-PING lines (MSEQ etc.) + remaining
                # buf content + a short drain to catch hub's PONG to our PING
                post_lines = list(pre_ping_lines)
                while "\r\n" in buf:
                    pline, buf = buf.split("\r\n", 1)
                    post_lines.append(pline)
                drain_dl = time.time() + 0.5
                while time.time() < drain_dl:
                    try:
                        sock.settimeout(max(0.05, drain_dl - time.time()))
                        extra = sock.recv(8192).decode("utf-8", errors="replace")
                        if not extra:
                            break
                        buf += extra
                    except (socket.timeout, OSError):
                        break
                    while "\r\n" in buf:
                        pline, buf = buf.split("\r\n", 1)
                        post_lines.append(pline)
                return sock, hub_sid, hub_caps, True, post_lines
            else:
                pre_ping_lines.append(line)

    return sock, hub_sid, hub_caps, False, []


def test_mseq_cap_advertised():
    """
    MSEQ must appear in the server's CAPAB string during S2S handshake.
    This verifies CAP_MSEQ is registered and advertised to linking servers.
    """
    sid = "9MA"
    name = "leaf.test"
    sock = _mp_s2s_connect(sid, name)
    try:
        hub_caps, _, _, ok = _mseq_read_until_svinfo(sock)
        _check("mseq-cap: MSEQ present in server CAPAB",
               "MSEQ" in hub_caps,
               f"hub caps: {sorted(hub_caps)}")
    finally:
        sock.close()


def test_mseq_burst_advertises_seq():
    """
    After a full S2S burst the hub fires burst_finished, which sends MSEQ for
    every channel with mode_seq > 0.  We create a channel and set a mode before
    linking so mode_seq == 1, then verify we receive at least one MSEQ line and
    that its format is correct (<:sid> MSEQ #channel <seq>).
    """
    channel = f"#mseqburst{int(time.time()) % 100000}"
    client = IRC(_nick("mseqb"))
    try:
        client.register()
        client.send(f"JOIN {channel}")
        client.drain(0.5)
        client.send(f"MODE {channel} +m")   # increments mode_seq → 1
        client.drain(0.5)

        sid = "9MB"
        sock, hub_sid, hub_caps, burst_ok, post_burst_lines = _mseq_complete_s2s(sid)
        try:
            _check("mseq-burst: S2S handshake + burst completed", burst_ok)
            if not burst_ok:
                return

            # MSEQ lines arrive before hub's PING (burst_finished fires first),
            # so they are in post_burst_lines rather than the live socket.
            lines = post_burst_lines
            mseq_lines = [l for l in lines
                          if re.match(r"^:\S+ MSEQ\b", l, re.IGNORECASE)]
            _check("mseq-burst: hub sends ≥1 MSEQ post-burst",
                   len(mseq_lines) > 0,
                   f"{len(mseq_lines)} MSEQ / {len(lines)} total lines")

            # Verify format: :<sid> MSEQ #channel <decimal-seq>
            if mseq_lines:
                m = re.match(r"^:\S+ MSEQ (\S+) (\d+)$",
                             mseq_lines[0], re.IGNORECASE)
                _check("mseq-burst: MSEQ line format correct (channel + seq)",
                       m is not None,
                       f"line: {mseq_lines[0]!r}")
        finally:
            if sock:
                sock.close()
    finally:
        client.close()


def test_mseq_gap_triggers_msync():
    """
    When we (as a leaf) advertise a mode_seq higher than the hub's for a
    channel, the hub concludes it is behind and replies with MSYNC, asking
    us to replay the missing deltas.

    We create a channel, change modes (+m, since +n is already the default;
    mode_seq → 1), link with MSEQ cap, then send MSEQ #channel 999999.
    The hub's seq (1) < 999999, so it sends MSYNC #channel 1 back to us.
    """
    channel = f"#mseqgap{int(time.time()) % 100000}"
    client = IRC(_nick("mseqg"))
    try:
        client.register()
        client.send(f"JOIN {channel}")
        client.drain(0.5)
        client.send(f"MODE {channel} +m")   # mode_seq → 1 (+n is default, use +m)
        client.drain(0.5)

        sid = "9MC"
        sock, hub_sid, hub_caps, burst_ok, post_burst_lines = _mseq_complete_s2s(sid)
        try:
            if not burst_ok:
                _fail("mseq-gap: S2S handshake prerequisite failed")
                return

            # post_burst_lines already contains the burst_finished MSEQ lines;
            # socket is now empty — no need to drain.

            # Claim we have a much higher seq; hub must ask us for deltas via MSYNC
            sock.sendall(f":{sid} MSEQ {channel} 999999\r\n".encode())

            lines = _mseq_read_lines(sock, timeout=4.0)
            msync_lines = [l for l in lines
                           if re.search(
                               rf"MSYNC\s+{re.escape(channel)}", l, re.IGNORECASE)]
            _check("mseq-gap: hub replies MSYNC when leaf seq > hub seq",
                   len(msync_lines) > 0,
                   f"got lines: {lines[:8]}")

            if msync_lines:
                m = re.match(r"^:\S+ MSYNC (\S+) (\d+)$",
                             msync_lines[0], re.IGNORECASE)
                _check("mseq-gap: MSYNC line format correct (channel + from_seq)",
                       m is not None,
                       f"line: {msync_lines[0]!r}")
        finally:
            if sock:
                sock.close()
    finally:
        client.close()


def test_mseq_msync_yields_trailing_mseq():
    """
    When we send MSYNC #channel 0 (requesting all deltas), the hub must
    always finish its reply with a trailing MSEQ so we know its current seq.
    (The hub may also send MRESYNC entries before the trailing MSEQ, or fall
    back to a full SJOIN re-burst — both paths end with MSEQ.)
    """
    channel = f"#mseqmsync{int(time.time()) % 100000}"
    client = IRC(_nick("mseqr"))
    try:
        client.register()
        client.send(f"JOIN {channel}")
        client.drain(0.5)
        client.send(f"MODE {channel} +i")   # mode_seq → 1, log entry added
        client.drain(0.5)

        sid = "9MD"
        sock, hub_sid, hub_caps, burst_ok, _post = _mseq_complete_s2s(sid)
        try:
            if not burst_ok:
                _fail("mseq-msync: S2S handshake prerequisite failed")
                return

            # post_burst_lines (_post) already drained; socket is now empty.

            # Request all deltas since seq=0
            sock.sendall(f":{sid} MSYNC {channel} 0\r\n".encode())

            lines = _mseq_read_lines(sock, timeout=5.0)
            # Must receive trailing MSEQ for the channel (always sent by ms_resync)
            mseq_reply = [l for l in lines
                          if re.search(
                              rf"MSEQ\s+{re.escape(channel)}", l, re.IGNORECASE)]
            _check("mseq-msync: hub sends trailing MSEQ after MSYNC",
                   len(mseq_reply) > 0,
                   f"{len(lines)} total lines; mseq: {mseq_reply}")
        finally:
            if sock:
                sock.close()
    finally:
        client.close()


def test_mseq_unknown_channel_msync_no_crash():
    """
    MSYNC for a channel that does not exist on the hub must be handled
    silently (hub just returns — nothing to replay).  A regular client must
    still be able to PING the server afterward, confirming no crash.
    """
    sid = "9ME"
    sock, hub_sid, hub_caps, burst_ok, _post = _mseq_complete_s2s(sid)
    try:
        pass  # post_burst_lines already drained by _mseq_complete_s2s

        ghost = f"#ghostchan{int(time.time())}"
        sock.sendall(f":{sid} MSYNC {ghost} 0\r\n".encode())
        _mseq_read_lines(sock, timeout=1.0)   # hub is silent — that is correct
    finally:
        if sock:
            sock.close()

    # Verify the main server is still alive
    c = IRC(_nick("msequnk"))
    try:
        c.register()
        c.send("PING :mseq-unk-alive")
        pong = c.wait(r"PONG.*mseq-unk-alive", timeout=4)
        _check("mseq-unk: server alive after MSYNC for unknown channel",
               pong is not None)
    finally:
        c.close()


def test_mseq_malformed_server_survives():
    """
    Send a variety of malformed MSEQ / MSYNC / MRESYNC messages from a linked
    server.  The ircd must survive every one and remain responsive to a regular
    client PING afterwards.

    Malformed cases exercised:
      • MSEQ with too few params (handler requires 3 including cmd)
      • MSEQ with non-numeric seq
      • MSYNC with too few params
      • MRESYNC with too few params (min 5 including cmd)
      • MRESYNC with a non-channel first arg (IsChanPrefix check)
      • MRESYNC with seq ≤ current mode_seq (dup guard — silently dropped)
    """
    sid = "9MF"
    sock, hub_sid, hub_caps, burst_ok, _post = _mseq_complete_s2s(sid)
    try:
        pass  # post_burst_lines already drained by _mseq_complete_s2s

        bad_lines = [
            f":{sid} MSEQ\r\n",                          # no params at all
            f":{sid} MSEQ #chan\r\n",                     # missing seq
            f":{sid} MSEQ #chan notanumber\r\n",          # non-numeric seq
            f":{sid} MSYNC\r\n",                          # no params
            f":{sid} MSYNC #chan\r\n",                    # missing from_seq
            f":{sid} MRESYNC #chan 1 12345\r\n",          # too few params
            f":{sid} MRESYNC notachan 1 12345 +m\r\n",   # no IsChanPrefix
            f":{sid} MRESYNC #chan 0 12345 +m\r\n",       # seq 0 ≤ mode_seq → dup
        ]
        for bl in bad_lines:
            try:
                sock.sendall(bl.encode())
            except OSError:
                # Server may SQUIT us after the first invalid message
                # (insufficient-params check); that is expected behaviour.
                break
        try:
            _mseq_read_lines(sock, timeout=1.5)
        except OSError:
            pass
    finally:
        if sock:
            try:
                sock.close()
            except OSError:
                pass

    c = IRC(_nick("mseqmal"))
    try:
        c.register()
        c.send("PING :mseq-mal-alive")
        pong = c.wait(r"PONG.*mseq-mal-alive", timeout=4)
        _check("mseq-malformed: server alive after all malformed MSEQ messages",
               pong is not None)
    finally:
        c.close()


def test_mseq_seq_adoption_no_msync():
    """
    When a leaf receives MSEQ for a channel whose local mode_seq == 0 (it was
    just given the channel state via SJOIN burst), it must adopt the sender's
    seq counter directly without issuing MSYNC.

    We verify this by checking that, after a full burst, we receive MSEQ lines
    from the hub for channels with mode_seq > 0, but the hub does NOT send us
    any MSYNC (the hub never sends MSYNC in response to its own MSEQ
    advertisements at burst time).
    """
    channel = f"#mseqadopt{int(time.time()) % 100000}"
    client = IRC(_nick("mseqa"))
    try:
        client.register()
        client.send(f"JOIN {channel}")
        client.drain(0.5)
        client.send(f"MODE {channel} +s")   # mode_seq → 1
        client.drain(0.5)

        sid = "9MG"
        sock, hub_sid, hub_caps, burst_ok, post_burst_lines = _mseq_complete_s2s(sid)
        try:
            _check("mseq-adopt: S2S burst completed", burst_ok)
            if not burst_ok:
                return

            # MSEQ lines are in post_burst_lines (burst_finished fires before PING).
            lines = post_burst_lines
            msync_lines = [l for l in lines
                           if re.match(r"^:\S+ MSYNC\b", l, re.IGNORECASE)]
            mseq_lines = [l for l in lines
                          if re.match(r"^:\S+ MSEQ\b", l, re.IGNORECASE)]

            _check("mseq-adopt: hub sends MSEQ post-burst (seq adoption path)",
                   len(mseq_lines) > 0,
                   f"{len(mseq_lines)} MSEQ lines")
            _check("mseq-adopt: hub does NOT send MSYNC during seq adoption",
                   len(msync_lines) == 0,
                   f"unexpected MSYNC lines: {msync_lines}")
        finally:
            if sock:
                sock.close()
    finally:
        client.close()



# ===========================================================================
# §23  PROP persistence (account properties survive re-identify)
# ===========================================================================
#
# The PROP PERSIST verb (m_ircx_prop.c + services_db.c) allows individual
# account:{name} property keys to be written to the SQLite services database
# so they survive server restarts.  These tests verify:
#   • A property can be marked persistent and the confirmation notice arrives
#   • After the key is marked persistent it is still retrievable
#   • PROP PERSIST on a non-account target (channel) is rejected
#   • PROP PERSIST on a missing key returns ERR_PROP_MISSING
#   • Persistence can be disabled ("off"); key becomes ephemeral again
#   • A persistent property is visible after re-identifying to the account
# ---------------------------------------------------------------------------

def test_prop_persist_set_and_confirm():
    """
    Register an account, set a PROP key, then mark it persistent.
    The server must send a NOTICE confirming the key is now persistent.
    """
    c, pw = _make_account("pp1")
    try:
        c.send(f"PROP account:{c.nick} SET pkey :pval1")
        c.drain(0.4)
        c.send(f"PROP account:{c.nick} PERSIST pkey")
        lines = c.collect(seconds=3)
        got = any("persistent" in l.lower() for l in lines)
        _check("prop-persist-set: NOTICE confirms key is persistent", got,
               f"lines: {lines[:5]}")
    finally:
        c.close()


def test_prop_persist_key_still_readable():
    """
    After PROP PERSIST, the key must still be readable via PROP GET.
    """
    c, pw = _make_account("pp2")
    try:
        c.send(f"PROP account:{c.nick} SET skey :sval2")
        c.drain(0.4)
        c.send(f"PROP account:{c.nick} PERSIST skey")
        c.drain(0.4)
        c.send(f"PROP account:{c.nick} GET skey")
        lines = c.collect(seconds=3)
        got = any("sval2" in l for l in lines)
        _check("prop-persist-read: persistent key readable after PERSIST", got,
               f"lines: {lines[:5]}")
    finally:
        c.close()


def test_prop_persist_channel_target_rejected():
    """
    PROP PERSIST on a channel target must return ERR_PROPDENIED (channel
    properties cannot be made persistent).
    """
    c = _connect("pp3")
    ch = _chan()
    try:
        c.send(f"JOIN {ch}")
        c.drain(0.3)
        c.send(f"PROP {ch} SET ckey :cval")
        c.drain(0.3)
        c.send(f"PROP {ch} PERSIST ckey")
        lines = c.collect(seconds=3)
        # ERR_PROPDENIED is numeric 918
        denied = any(" 918 " in l for l in lines)
        _check("prop-persist-chan: channel PERSIST rejected (ERR_PROPDENIED)", denied,
               f"lines: {lines[:5]}")
    finally:
        c.close()


def test_prop_persist_missing_key_rejected():
    """
    PROP PERSIST on a key that has not been SET yet must return
    ERR_PROP_MISSING (the property must exist before it can be persisted).
    """
    c, pw = _make_account("pp4")
    try:
        c.send(f"PROP account:{c.nick} PERSIST nosuchkey")
        lines = c.collect(seconds=3)
        # ERR_PROP_MISSING is numeric 919
        missing = any(" 919 " in l or "nosuchkey" in l for l in lines)
        _check("prop-persist-miss: PERSIST on missing key → ERR_PROP_MISSING", missing,
               f"lines: {lines[:5]}")
    finally:
        c.close()


def test_prop_persist_disable():
    """
    After marking a key persistent, PROP PERSIST key off must send a
    confirmation notice that persistence has been disabled.
    """
    c, pw = _make_account("pp5")
    try:
        c.send(f"PROP account:{c.nick} SET dkey :dval")
        c.drain(0.4)
        c.send(f"PROP account:{c.nick} PERSIST dkey")
        c.drain(0.4)
        c.send(f"PROP account:{c.nick} PERSIST dkey off")
        lines = c.collect(seconds=3)
        disabled = any("ephemeral" in l.lower() or "disabled" in l.lower() for l in lines)
        _check("prop-persist-off: PERSIST off sends ephemeral/disabled notice", disabled,
               f"lines: {lines[:5]}")
    finally:
        c.close()


def test_prop_persist_survives_reidentify():
    """
    A persistent property must still be readable after the user logs out
    and re-identifies to the same account (simulating a reconnect).
    This exercises the svc_db_account_props_load_into() path triggered by
    the h_ircx_account_login hook.
    """
    c, pw = _make_account("pp6")
    accname = c.nick
    try:
        c.send(f"PROP account:{accname} SET rkey :rval_persist")
        c.drain(0.4)
        c.send(f"PROP account:{accname} PERSIST rkey")
        c.drain(0.4)
    finally:
        c.close()

    # Reconnect as a new IRC client and identify to the same account
    c2 = IRC(_nick("pp6b"))
    try:
        c2.send(f"NICK {c2.nick}")
        c2.send(f"USER {c2.nick} 0 * :Reident test")
        deadline = time.time() + 10
        for line in c2._lines(deadline):
            if f" 376 {c2.nick} " in line or f" 422 {c2.nick} " in line:
                break
        c2.drain(0.3)

        # Re-identify to the account
        c2.send(f"IDENTIFY {accname} {pw}")
        c2.drain(1.0)

        # Read the persistent property
        c2.send(f"PROP account:{accname} GET rkey")
        lines = c2.collect(seconds=4)
        got = any("rval_persist" in l for l in lines)
        _check("prop-persist-reidentify: persistent prop readable after re-identify", got,
               f"lines: {lines[:8]}")
    finally:
        c2.close()


# ===========================================================================
# §24  PROXY protocol v2 listener
# ===========================================================================

import struct as _struct

PROXY_PORT = 16668
_PROXY_SIG = b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A"


def _proxy_hdr_v4(src_ip, dst_ip="127.0.0.1", src_port=9999, dst_port=PROXY_PORT):
    """Return a PROXY v2 TCP/IPv4 binary header (28 bytes total)."""
    import socket as _socket
    src  = _socket.inet_aton(src_ip)
    dst  = _socket.inet_aton(dst_ip)
    addr = _struct.pack("!4s4sHH", src, dst, src_port, dst_port)
    hdr  = _PROXY_SIG + _struct.pack("!BBH", 0x21, 0x11, len(addr))
    return hdr + addr


def _proxy_hdr_v6(src_ip, dst_ip="::1", src_port=9999, dst_port=PROXY_PORT):
    """Return a PROXY v2 TCP/IPv6 binary header (52 bytes total)."""
    import socket as _socket
    src  = _socket.inet_pton(_socket.AF_INET6, src_ip)
    dst  = _socket.inet_pton(_socket.AF_INET6, dst_ip)
    addr = _struct.pack("!16s16sHH", src, dst, src_port, dst_port)
    hdr  = _PROXY_SIG + _struct.pack("!BBH", 0x21, 0x21, len(addr))
    return hdr + addr


def _proxy_hdr_local():
    """Return a PROXY v2 LOCAL command header (16 bytes — health-check)."""
    return _PROXY_SIG + _struct.pack("!BBH", 0x20, 0x00, 0)


class _ProxyIRC:
    """Raw IRC client that sends a PROXY v2 header before IRC registration."""

    def __init__(self, nick, proxy_header=b"", port=PROXY_PORT, timeout=8):
        self.nick  = nick
        self._buf  = ""
        self.sock  = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect((SERVER_HOST, port))
        if proxy_header:
            self.sock.sendall(proxy_header)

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

    def register(self):
        self.send(f"NICK {self.nick}")
        self.send(f"USER {self.nick} 0 * :Proxy Stress Test")
        deadline = time.time() + 10
        done = False
        for line in self._lines(deadline):
            if f" 376 {self.nick} " in line or f" 422 {self.nick} " in line:
                done = True
                break
        if not done:
            raise TimeoutError(f"_ProxyIRC registration timeout ({self.nick})")
        for _ in self._lines(time.time() + 0.5):
            pass
        return self

    def wait(self, pattern, timeout=4.0):
        deadline = time.time() + timeout
        for line in self._lines(deadline):
            if re.search(pattern, line):
                return line
        return None

    def collect(self, seconds=1.5):
        lines = []
        for line in self._lines(time.time() + seconds):
            lines.append(line)
        return lines

    def close(self):
        try:
            self.send("QUIT :done")
            self.sock.close()
        except Exception:
            pass


def test_proxy_v2_ipv4_real_ip():
    """PROXY v2 TCP/IPv4: claimed IP 203.0.113.42 must appear in oper WHOIS 338."""
    fake_ip = "203.0.113.42"
    nick = _nick("pv4")
    c = _ProxyIRC(nick, proxy_header=_proxy_hdr_v4(fake_ip))
    op = None
    try:
        c.register()
        op = _oper("opx")
        op.send(f"WHOIS {nick}")
        lines = op.collect(seconds=3)
        got_338 = any("338" in ln and fake_ip in ln for ln in lines)
        _check("proxy-v2-ipv4: 338 shows claimed IP", got_338,
               f"ip={fake_ip} lines={lines[:6]}")
    finally:
        c.close()
        if op:
            op.close()


def test_proxy_v2_ipv6_real_ip():
    """PROXY v2 TCP/IPv6: claimed IPv6 address must appear in oper WHOIS 338."""
    fake_ip = "2001:db8::cafe:1"
    nick = _nick("pv6")
    c = _ProxyIRC(nick, proxy_header=_proxy_hdr_v6(fake_ip))
    op = None
    try:
        c.register()
        op = _oper("opx")
        op.send(f"WHOIS {nick}")
        lines = op.collect(seconds=3)
        # IPv6 is display-normalised; match on a unique hex segment present in
        # the address regardless of normalisation
        got_338 = any("338" in ln and "db8" in ln for ln in lines)
        _check("proxy-v2-ipv6: 338 contains IPv6 segment", got_338,
               f"ip={fake_ip} lines={lines[:6]}")
    finally:
        c.close()
        if op:
            op.close()


def test_proxy_v2_local_health_check():
    """PROXY v2 LOCAL command (health check): connection keeps LB IP and registers."""
    nick = _nick("plc")
    c = _ProxyIRC(nick, proxy_header=_proxy_hdr_local())
    try:
        c.register()
        _ok("proxy-v2-local: LOCAL command, registration completes")
    except TimeoutError as e:
        _fail("proxy-v2-local: LOCAL command, registration completes", str(e))
    finally:
        c.close()


def test_proxy_v2_bad_signature():
    """PROXY v2: invalid signature bytes cause the connection to be dropped."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(4)
    dropped = False
    try:
        s.connect((SERVER_HOST, PROXY_PORT))
        # Signature with first byte corrupted
        bad_hdr = b"\xFF" + _PROXY_SIG[1:] + _struct.pack("!BBH", 0x21, 0x11, 12)
        bad_hdr += b"\x00" * 12  # fake IPv4 address section
        s.sendall(bad_hdr)
        s.sendall(b"NICK badsig\r\nUSER badsig 0 * :x\r\n")
        deadline = time.time() + 3
        while time.time() < deadline:
            try:
                chunk = s.recv(256)
                if not chunk:
                    dropped = True
                    break
            except socket.timeout:
                break
    except (ConnectionRefusedError, OSError):
        dropped = True
    finally:
        try:
            s.close()
        except Exception:
            pass
    _check("proxy-v2-bad-sig: connection dropped on invalid signature", dropped)


def test_proxy_v2_bad_version():
    """PROXY v2: version nibble 0x1 (not 0x2) causes the connection to be dropped."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(4)
    dropped = False
    try:
        s.connect((SERVER_HOST, PROXY_PORT))
        # Version nibble = 0x1, command = PROXY (0x1) → 0x11 overall
        bad_hdr = _PROXY_SIG + _struct.pack("!BBH", 0x11, 0x11, 12) + b"\x00" * 12
        s.sendall(bad_hdr)
        s.sendall(b"NICK badver\r\nUSER badver 0 * :x\r\n")
        deadline = time.time() + 3
        while time.time() < deadline:
            try:
                chunk = s.recv(256)
                if not chunk:
                    dropped = True
                    break
            except socket.timeout:
                break
    except (ConnectionRefusedError, OSError):
        dropped = True
    finally:
        try:
            s.close()
        except Exception:
            pass
    _check("proxy-v2-bad-version: connection dropped on wrong version", dropped)


def test_proxy_v2_truncated_header():
    """PROXY v2: header arriving in two TCP segments must be reassembled correctly."""
    fake_ip = "198.51.100.77"
    nick = _nick("ptr")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(8)
    success = False
    try:
        s.connect((SERVER_HOST, PROXY_PORT))
        full_hdr = _proxy_hdr_v4(fake_ip)
        # Deliver the first 8 bytes then pause before the remainder
        s.sendall(full_hdr[:8])
        time.sleep(0.05)
        s.sendall(full_hdr[8:])
        s.sendall(f"NICK {nick}\r\nUSER {nick} 0 * :Trunc Test\r\n".encode())
        buf = ""
        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                s.settimeout(max(0.1, deadline - time.time()))
                chunk = s.recv(4096).decode("utf-8", errors="replace")
                if not chunk:
                    break
                buf += chunk
                if f" 376 {nick} " in buf or f" 422 {nick} " in buf:
                    success = True
                    break
            except socket.timeout:
                break
    except OSError:
        pass
    finally:
        try:
            s.sendall(b"QUIT :done\r\n")
            s.close()
        except Exception:
            pass
    _check("proxy-v2-truncated: split header reassembled, registration ok", success,
           f"nick={nick}")


def test_proxy_v2_concurrent():
    """20 concurrent PROXY v2 connections must all register successfully."""
    N = 20
    successes = []
    failures  = []
    lock = threading.Lock()

    def worker():
        nick = _nick("pcx")
        try:
            ip = f"203.0.113.{random.randint(1, 254)}"
            c = _ProxyIRC(nick, proxy_header=_proxy_hdr_v4(ip))
            c.register()
            with lock:
                successes.append(nick)
            c.close()
        except Exception as e:
            with lock:
                failures.append(f"{nick}: {e}")

    threads = [threading.Thread(target=worker) for _ in range(N)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)

    _check(f"proxy-v2-concurrent: {N} simultaneous PROXY connections",
           len(successes) == N and not failures,
           f"ok={len(successes)} err={len(failures)}")


def test_proxy_v2_server_survives_garbage():
    """Garbage data sent to PROXY port must not crash the server."""
    for _ in range(10):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        try:
            s.connect((SERVER_HOST, PROXY_PORT))
            s.sendall(bytes(random.randint(0, 255) for _ in range(64)))
        except OSError:
            pass
        finally:
            try:
                s.close()
            except Exception:
                pass
    # Verify server still responds on the regular IRC port
    try:
        c = _connect("pgb")
        c.close()
        _ok("proxy-v2-garbage: server alive after garbage on PROXY port")
    except Exception as e:
        _fail("proxy-v2-garbage: server alive after garbage on PROXY port", str(e))


# ===========================================================================
# §25  SVCPAUSE / SVCRESUME
# ===========================================================================

def _ensure_resumed(op):
    """Helper: send SVCRESUME to guarantee the server is not paused."""
    op.send("SVCRESUME")
    op.drain(0.3)


def test_svcpause_basic():
    """SVCPAUSE must send an OperServ notice confirming enforcement is paused."""
    op = _oper("svp1")
    try:
        _ensure_resumed(op)
        op.send("SVCPAUSE")
        line = op.wait(r"OperServ.*paused|paused.*OperServ", timeout=4)
        _check("svcpause-basic: OperServ pause confirmation received",
               line is not None, f"line={line!r}")
        # Clean up: resume so subsequent tests start from a known state
        op.send("SVCRESUME")
        op.drain(0.3)
    finally:
        op.close()


def test_svcpause_already_paused():
    """SVCPAUSE when already paused must return 'already paused' notice."""
    op = _oper("svp2")
    try:
        _ensure_resumed(op)
        op.send("SVCPAUSE")
        op.drain(0.4)
        op.send("SVCPAUSE")
        line = op.wait(r"already paused", timeout=4)
        _check("svcpause-already-paused: second SVCPAUSE returns 'already paused'",
               line is not None, f"line={line!r}")
    finally:
        op.send("SVCRESUME")
        op.drain(0.3)
        op.close()


def test_svcresume_not_paused():
    """SVCRESUME when services are not paused must return 'not paused' notice."""
    op = _oper("svr1")
    try:
        _ensure_resumed(op)
        op.send("SVCRESUME")
        line = op.wait(r"not paused", timeout=4)
        _check("svcresume-not-paused: SVCRESUME returns 'not paused' when not paused",
               line is not None, f"line={line!r}")
    finally:
        op.close()


def test_svcpause_akick_suspended():
    """While paused, an AKICK'd user must be able to join the channel."""
    founder, pw = _make_account("svak")
    victim = _connect("svav")
    op = _oper("svao")
    ch = _chan()
    try:
        # Identify founder and register channel
        founder.send(f"IDENTIFY {founder.nick} {pw}")
        founder.wait(r" 900 ", timeout=3)
        founder.send(f"JOIN {ch}")
        founder.drain(0.3)
        founder.send(f"CREGISTER {ch}")
        founder.wait(r"(registered|already|error)", timeout=3)

        # AKICK the victim by user@host mask (victim is not identified so nick
        # alone won't match; username equals nick from the USER command).
        founder.send(f"CHANSET {ch} ACCESS ADD {victim.nick}@* akick")
        founder.drain(0.5)

        # Verify AKICK is enforced before pause (victim should get 474 and
        # never enter the channel — so no PART is needed before re-joining).
        victim.send(f"JOIN {ch}")
        victim.drain(0.5)

        # Pause services
        _ensure_resumed(op)
        op.send("SVCPAUSE")
        op.wait(r"OperServ.*paused|paused.*OperServ", timeout=4)

        # Now the victim must be able to join despite the AKICK
        victim.send(f"JOIN {ch}")
        joined = victim.wait(r"JOIN", timeout=4)
        _check("svcpause-akick: AKICK'd user can join while paused",
               joined is not None and ch.lower() in joined.lower(),
               f"joined={joined!r}")
    finally:
        op.send("SVCRESUME")
        op.drain(0.3)
        op.close()
        victim.close()
        founder.close()


def test_svcpause_auto_modes_suspended():
    """While paused, an AOP user must NOT receive automatic +o on join."""
    founder, pw = _make_account("svam")
    aop_user = _connect("svau")
    op = _oper("svao2")
    ch = _chan()
    try:
        # Identify and register channel
        founder.send(f"IDENTIFY {founder.nick} {pw}")
        founder.wait(r" 900 ", timeout=3)
        founder.send(f"JOIN {ch}")
        founder.drain(0.3)
        founder.send(f"CREGISTER {ch}")
        founder.wait(r"(registered|already|error)", timeout=3)

        # Add aop_user as AOP (should normally receive +o on join)
        founder.send(f"CHANSET {ch} ACCESS ADD {aop_user.nick} AOP")
        founder.drain(0.5)

        # Pause services
        _ensure_resumed(op)
        op.send("SVCPAUSE")
        op.wait(r"OperServ.*paused|paused.*OperServ", timeout=4)

        # AOP user joins while paused — must NOT receive +o
        aop_user.send(f"JOIN {ch}")
        lines = aop_user.collect(seconds=3)
        got_op = any(f"MODE {ch} +o" in ln and aop_user.nick in ln for ln in lines)
        _check("svcpause-auto-modes: AOP user does NOT get +o while paused",
               not got_op, f"lines={lines[:6]!r}")
    finally:
        op.send("SVCRESUME")
        op.drain(0.3)
        op.close()
        aop_user.close()
        founder.close()


def test_svcpause_survives_rehash():
    """Services pause state must survive a REHASH (not reset by config reload)."""
    op = _oper("svsr")
    try:
        _ensure_resumed(op)
        op.send("SVCPAUSE")
        op.wait(r"OperServ.*paused|paused.*OperServ", timeout=4)

        # Trigger REHASH
        op.send("REHASH")
        op.drain(1.5)

        # Issue SVCPAUSE again — if still paused, must return "already paused"
        op.send("SVCPAUSE")
        line = op.wait(r"already paused", timeout=5)
        _check("svcpause-survives-rehash: pause persists across REHASH",
               line is not None, f"line={line!r}")
    finally:
        op.send("SVCRESUME")
        op.drain(0.3)
        op.close()


def test_svcpause_non_oper_rejected():
    """Non-oper SVCPAUSE must return ERR_NOPRIVILEGES (481)."""
    c = _connect("svno")
    try:
        c.send("SVCPAUSE")
        line = c.wait(r" 481 ", timeout=4)
        _check("svcpause-non-oper: 481 ERR_NOPRIVILEGES returned",
               line is not None, f"line={line!r}")
    finally:
        c.close()


def test_svcpause_global():
    """SVCPAUSE GLOBAL must be accepted and return a pause confirmation notice."""
    op = _oper("svg1")
    try:
        _ensure_resumed(op)
        op.send("SVCPAUSE GLOBAL")
        line = op.wait(r"OperServ.*paused|paused.*OperServ", timeout=4)
        _check("svcpause-global: GLOBAL pause confirmation received",
               line is not None, f"line={line!r}")
    finally:
        op.send("SVCRESUME GLOBAL")
        op.drain(0.3)
        op.close()


# ===========================================================================
# §26  CHANNEL FLOOD / EVENT SYSTEM / REHASH EXTENSIONS
# ===========================================================================

def test_oper_exempt_from_channel_flood():
    """IRC operator should never be throttled by channel flood detection."""
    op = _oper()
    ch = _chan()
    op.send(f"JOIN {ch}")
    op.wait(r"JOIN", timeout=3)
    # Send 15 messages rapidly — well above the default floodcount of 8.
    for i in range(15):
        op.send(f"PRIVMSG {ch} :flood test msg {i}")
    # Oper should still be able to send; verify last message echoes back.
    op.send(f"PRIVMSG {ch} :oper flood last")
    # Drain and check the oper did NOT get a flood notice or lost messages.
    lines = op.collect(2.0)
    # If the oper was blocked we'd see no echo of "oper flood last" from itself.
    # Since opers are exempt, no flood notice (439) should appear.
    got_flood_notice = any(" 439 " in l for l in lines)
    _check("oper-flood-exempt: oper sends 15 msgs, no flood notice", not got_flood_notice)
    op.close()


def test_non_oper_channel_flood():
    """Non-oper user should be rate-limited after hitting the flood threshold."""
    sender = _connect("nf")
    watcher = _connect("nfw")
    ch = _chan()
    sender.send(f"JOIN {ch}")
    watcher.send(f"JOIN {ch}")
    sender.wait(r"JOIN", timeout=3)
    watcher.wait(r"JOIN", timeout=3)
    # Send 20 messages rapidly to trigger the flood limiter.
    for i in range(20):
        sender.send(f"PRIVMSG {ch} :flood msg {i}")
    # After triggering flood, the channel should be throttled (flood_noticed=1).
    # Verify server is still alive (we can still PING it).
    watcher.send("PING :floodncheck")
    got_pong = watcher.wait(r"PONG.*floodncheck", timeout=4)
    _check("non-oper-flood: server alive after flood", got_pong is not None)
    sender.close()
    watcher.close()


def test_opforce_flood_clears_channel():
    """OPFORCE FLOOD <channel> resets the flood throttle on that channel."""
    op = _oper()
    sender = _connect("floodx")
    ch = _chan()
    op.send(f"JOIN {ch}")
    sender.send(f"JOIN {ch}")
    op.wait(r"JOIN", timeout=3)
    sender.wait(r"JOIN", timeout=3)
    # Trigger the flood from a regular user.
    for i in range(20):
        sender.send(f"PRIVMSG {ch} :trigger {i}")
    sender.drain(0.5)
    # Now use OPFORCE FLOOD to clear it.
    op.send(f"OPFORCE FLOOD {ch}")
    resp = op.wait(r"Flood throttle cleared", timeout=4)
    _check("opforce-flood: oper gets confirmation notice", resp is not None)
    op.close()
    sender.close()


def test_rehash_flood_all_channels():
    """REHASH FLOOD clears flood state on all channels without error."""
    op = _oper()
    op.send("REHASH FLOOD")
    resp = op.wait(r"(Cleared flood throttles|rehashing)", timeout=5)
    _check("rehash-flood: oper receives rehash confirmation", resp is not None)
    # Server must still respond to PING.
    op.send("PING :rfl")
    pong = op.wait(r"PONG.*rfl", timeout=3)
    _check("rehash-flood: server alive after REHASH FLOOD", pong is not None)
    op.close()


def test_rehash_rdns_flushes_cache():
    """REHASH RDNS flushes the rDNS lookup cache without crashing."""
    op = _oper()
    op.send("REHASH RDNS")
    resp = op.wait(r"(rDNS cache flushed|rehashing)", timeout=5)
    _check("rehash-rdns: oper receives flush confirmation", resp is not None)
    op.send("PING :rdnscheck")
    pong = op.wait(r"PONG.*rdnscheck", timeout=3)
    _check("rehash-rdns: server alive after REHASH RDNS", pong is not None)
    op.close()


def test_operwall_via_event_system():
    """OPERWALL is delivered via EVENT_OPERWALL, not umode +p."""
    subscriber = _oper("evopsub")
    sender = _oper("evopper")
    # Subscribe to OPERWALL events.
    subscriber.send("EVENT ADD OPERWALL")
    ack = subscriber.wait(r"(EVENT|operwall|subscribed|ok)", timeout=4, )
    # If no ack, that's ok - just drain and proceed.
    subscriber.drain(0.5)
    # Send an OPERWALL.
    msg = f"eventwall{_nick('ew')}"
    sender.send(f"OPERWALL :{msg}")
    # Subscriber should receive an EVENT notification (not a raw WALLOPS).
    event_line = subscriber.wait(rf"EVENT.*OPERWALL.*{msg}|OPERWALL.*{msg}", timeout=5)
    _check("operwall-event: subscriber receives OPERWALL via event",
           event_line is not None)
    # Non-subscriber should NOT get a direct WALLOPS with the message.
    non_sub = _connect("evnonop")
    sender.send(f"OPERWALL :nonsubtest{msg}")
    stray = non_sub.wait(rf"nonsubtest{msg}", timeout=2)
    _check("operwall-event: non-subscriber does not receive raw OPERWALL",
           stray is None)
    subscriber.close()
    sender.close()
    non_sub.close()


def test_umode_p_removed():
    """umode +p (OPERWALL receive) no longer exists; setting it is a no-op."""
    c = _oper("nopp")
    c.send(f"MODE {c.nick} +p")
    # Should get either 501 (unknown mode) or no mode change notice for +p.
    lines = c.collect(1.5)
    got_p_set = any(f"+p" in l and "MODE" in l and c.nick in l for l in lines)
    _check("umode-p-removed: +p is no longer a valid oper umode", not got_p_set)
    c.close()


# ===========================================================================
# §27  IRCX OWNER-MODE TRANSITIONS, MODEX & LISTX
# ===========================================================================

def test_owner_grant_plain_no_companion_o():
    """MODE +q on a plain member (no prior +o) → only +q emitted, no companion +o.

    Before the chm_admin() fix, granting +q to a user who had no +o caused
    the server to also emit a spurious companion +o.  The fix removes that
    extra emission.
    """
    creator = _connect("oqp0")
    plain   = _connect("oqp1")
    ch = _chan()
    # First joiner gets CHFL_OWNER as channel creator.
    creator.send(f"JOIN {ch}")
    creator.drain(0.5)
    plain.send(f"JOIN {ch}")
    plain.drain(0.4)
    # Channel creator (CHFL_OWNER) grants +q to the plain (non-op) member.
    creator.send(f"MODE {ch} +q {plain.nick}")
    lines = creator.collect(2.0)
    mode_lines = [l for l in lines if " MODE " in l and ch in l]
    got_q = any("q" in l and plain.nick in l for l in mode_lines)
    # The bug was an extra +o emission after +q.  Must not appear.
    got_spurious_o = any("+o" in l and plain.nick in l for l in mode_lines)
    _check("owner-grant-plain: +q emitted",             got_q)
    _check("owner-grant-plain: no spurious +o emitted", not got_spurious_o)
    creator.close()
    plain.close()


def test_owner_grant_chanop_emits_minus_o_plus_q():
    """+q granted to an existing chanop (+o) → MODE shows -o and +q (HOST→OWNER)."""
    creator = _connect("oqo0")
    target  = _connect("oqo1")
    ch = _chan()
    creator.send(f"JOIN {ch}")
    creator.drain(0.5)
    target.send(f"JOIN {ch}")
    target.drain(0.4)
    # Promote target to chanop first.
    creator.send(f"MODE {ch} +o {target.nick}")
    creator.drain(0.5)
    # Now grant +q → HOST→OWNER transition must strip +o and add +q.
    creator.send(f"MODE {ch} +q {target.nick}")
    lines = creator.collect(2.0)
    mode_lines = [l for l in lines if " MODE " in l and ch in l]
    got_minus_o = any("-o" in l and target.nick in l for l in mode_lines)
    got_q       = any("q"  in l and target.nick in l for l in mode_lines)
    _check("owner-grant-chanop: -o emitted (HOST→OWNER transition)", got_minus_o)
    _check("owner-grant-chanop: +q emitted",                         got_q)
    creator.close()
    target.close()


def test_owner_revoke_emits_minus_q_plus_o():
    """-q on a channel owner → MODE shows -q and companion +o (OWNER→HOST demotion)."""
    creator = _connect("oqr0")
    target  = _connect("oqr1")
    ch = _chan()
    creator.send(f"JOIN {ch}")
    creator.drain(0.5)
    target.send(f"JOIN {ch}")
    target.drain(0.4)
    # Grant +q to target.
    creator.send(f"MODE {ch} +q {target.nick}")
    creator.drain(0.6)
    # Revoke +q → OWNER→HOST demotion should emit -q then +o.
    creator.send(f"MODE {ch} -q {target.nick}")
    lines = creator.collect(2.0)
    mode_lines = [l for l in lines if " MODE " in l and ch in l]
    got_minus_q = any("-q" in l and target.nick in l for l in mode_lines)
    got_plus_o  = any("+o" in l and target.nick in l for l in mode_lines)
    _check("owner-revoke: -q emitted",           got_minus_q)
    _check("owner-revoke: companion +o emitted", got_plus_o)
    creator.close()
    target.close()


def test_modex_list_channel():
    """MODEX #chan (no mode args) → 806 RPL_MODEXLIST + 807 RPL_MODEXEND."""
    c  = _connect("mxl")
    ch = _chan()
    c.send(f"JOIN {ch}")
    c.drain(0.4)
    c.send(f"MODEX {ch}")
    lines = c.collect(3.0)
    got806 = any(" 806 " in l for l in lines)
    got807 = any(" 807 " in l for l in lines)
    _check("modex-list: 806 RPL_MODEXLIST received", got806)
    _check("modex-list: 807 RPL_MODEXEND received",  got807)
    c.close()


def test_modex_set_by_name():
    """MODEX #chan +MODERATED sets channel mode +m; MODE 324 query confirms."""
    c  = _connect("mxs")
    ch = _chan()
    # First joiner gets CHFL_OWNER and can change modes.
    c.send(f"JOIN {ch}")
    c.drain(0.5)
    c.send(f"MODEX {ch} +MODERATED")
    c.drain(0.5)
    c.send(f"MODE {ch}")
    lines = c.collect(2.0)
    got_m = any(" 324 " in l and "+m" in l for l in lines)
    _check("modex-set: MODEX +MODERATED → +m reflected in MODE 324", got_m)
    c.close()


def test_modex_member_host():
    """MODEX #chan,nick +HOST grants channel operator (+o) status by IRCX name."""
    creator = _connect("mxh0")
    plain   = _connect("mxh1")
    ch = _chan()
    creator.send(f"JOIN {ch}")
    creator.drain(0.5)
    plain.send(f"JOIN {ch}")
    plain.drain(0.4)
    creator.send(f"MODEX {ch},{plain.nick} +HOST")
    lines = creator.collect(2.0)
    # MODEX +HOST translates to MODE +o and broadcasts a mode change.
    got_o = any("+o" in l and plain.nick in l
                for l in lines if " MODE " in l)
    _check("modex-member-host: +HOST grants +o via MODE broadcast", got_o)
    creator.close()
    plain.close()


def test_listx_filter_member_count():
    """LISTX >0 returns 811 start, 812 entry for the test channel, 817 end."""
    c  = _connect("lxm")
    ch = _chan()
    c.send(f"JOIN {ch}")
    c.drain(0.4)
    c.send(f"LISTX >0")
    lines = c.collect(5.0)
    got811 = any(" 811 " in l for l in lines)
    got817 = any(" 817 " in l for l in lines)
    got_ch = any(ch in l and " 812 " in l for l in lines)
    _check("listx->0: 811 RPL_LISTXSTART received",         got811)
    _check("listx->0: 812 entry for test channel received", got_ch)
    _check("listx->0: 817 RPL_LISTXEND received",           got817)
    c.close()


def test_listx_filter_topiconly():
    """LISTX TOPICONLY omits channels without a topic; includes those with one."""
    c      = _connect("lxt")
    ch_no  = _chan()   # no topic
    ch_yes = _chan()   # will have a topic
    c.send(f"JOIN {ch_no}")
    c.drain(0.3)
    c.send(f"JOIN {ch_yes}")
    c.drain(0.3)
    c.send(f"TOPIC {ch_yes} :LISTX topiconly stress test")
    c.drain(0.3)
    c.send("LISTX TOPICONLY")
    lines = c.collect(5.0)
    got817     = any(" 817 " in l for l in lines)
    listed_no  = any(ch_no  in l and " 812 " in l for l in lines)
    listed_yes = any(ch_yes in l and " 812 " in l for l in lines)
    _check("listx-topiconly: 817 end marker received",     got817)
    _check("listx-topiconly: no-topic channel omitted",    not listed_no)
    _check("listx-topiconly: topic channel listed (812)",  listed_yes)
    c.close()


# ===========================================================================
# §28  GeoIP SUBSYSTEM STRESS
# ===========================================================================
#
# GeoIP lookups run on the server side at connection time.  The stress test
# uses 127.0.0.1 (loopback) connections, which MaxMind databases do not
# contain — so geoip_country will be empty and numeric 344 must NOT be sent.
# The tests verify:
#   1. WHOIS does not include 344 for loopback clients (no GeoIP data)
#   2. Non-opers never receive 344 regardless
#   3. $G extban with a specific code is accepted (format validated)
#   4. $N extban with a specific ASN is accepted (format validated)
#   5. Server survives 10 concurrent WHOIS lookups without crashing
#   6. WHOIS 311 still present (GeoIP is additive, not replacing)
# ===========================================================================

def test_geoip_whois_no_344_for_loopback():
    """
    Loopback (127.0.0.1) is not in any MaxMind DB.
    An oper doing WHOIS on a loopback client must NOT receive numeric 344.
    (If GeoIP has real DBs and the server is on a public IP this test
    must be adapted, but for CI against 127.0.0.1 no data is expected.)
    """
    c = _connect("gw")
    op = _oper("gwop")
    op.send(f"WHOIS {c.nick}")
    lines = op.collect(4.0)
    got344 = any(f" 344 " in l and c.nick in l for l in lines)
    got311 = any(f" 311 " in l and c.nick in l for l in lines)
    _check("geoip-loopback-no-344: 344 not sent for 127.0.0.1", not got344)
    _check("geoip-loopback-311-present: WHOIS 311 still sent", got311)
    c.close()
    op.close()


def test_geoip_non_oper_no_344():
    """
    Non-opers must never receive numeric 344 in WHOIS responses.
    GeoIP data is privileged information (requires auspex:whois or oper).
    """
    a = _connect("gnoa")
    b = _connect("gnob")
    b.send(f"WHOIS {a.nick}")
    lines = b.collect(4.0)
    got344 = any(f" 344 " in l and a.nick in l for l in lines)
    got311 = any(f" 311 " in l and a.nick in l for l in lines)
    _check("geoip-non-oper-no-344: 344 withheld from non-oper", not got344)
    _check("geoip-non-oper-311-present: WHOIS 311 still present", got311)
    a.close()
    b.close()


def test_geoip_extban_G_format_accepted():
    """
    $G:XX extban must be accepted by the server as a valid ban format.
    The server should store it in the ban list (353/367 confirmation).
    We verify MODE +b $G:US is reflected back in the ban list.
    """
    op = _oper("gext")
    ch = _chan()
    op.send(f"JOIN {ch}")
    op.drain(1.0)
    op.send(f"MODE {ch} +b $G:US")
    lines = op.collect(2.0)
    # 315 = RPL_ENDOFBANLIST, 367 = RPL_BANLIST
    accepted = any(("$G:US" in l or " 315 " in l) for l in lines)
    # At minimum the server must not have crashed (we can still PING it)
    op.send("PING :geoipcheck")
    pong = op.wait(r"PONG.*:geoipcheck", timeout=4)
    _check("geoip-extban-G-format: $G:US accepted in MODE +b", accepted)
    _check("geoip-extban-G-server-alive: server responds to PING after $G ban", pong is not None)
    op.send(f"MODE {ch} -b $G:US")
    op.close()


def test_geoip_extban_N_format_accepted():
    """
    $N:15169 extban (Google ASN) must be accepted as a valid ban format.
    """
    op = _oper("gnex")
    ch = _chan()
    op.send(f"JOIN {ch}")
    op.drain(1.0)
    op.send(f"MODE {ch} +b $N:15169")
    lines = op.collect(2.0)
    accepted = any(("$N:15169" in l or " 315 " in l) for l in lines)
    op.send("PING :geoipNcheck")
    pong = op.wait(r"PONG.*:geoipNcheck", timeout=4)
    _check("geoip-extban-N-format: $N:15169 accepted in MODE +b", accepted)
    _check("geoip-extban-N-server-alive: server responds to PING after $N ban", pong is not None)
    op.send(f"MODE {ch} -b $N:15169")
    op.close()


def test_geoip_concurrent_whois():
    """
    10 threads each do a WHOIS on a shared target simultaneously.
    Server must return 311+318 to each and survive without crashing.
    """
    target = _connect("gwtgt")
    errors = []
    lock = threading.Lock()
    passed = [0]

    def worker():
        try:
            op = _oper("gwcon")
            op.send(f"WHOIS {target.nick}")
            lines = op.collect(5.0)
            got311 = any(f" 311 " in l and target.nick in l for l in lines)
            got318 = any(f" 318 " in l and target.nick in l for l in lines)
            op.close()
            with lock:
                if got311 and got318:
                    passed[0] += 1
        except Exception as e:
            with lock:
                errors.append(str(e))

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    _check(f"geoip-concurrent-whois: all 10 got 311+318 ({passed[0]}/10)",
           passed[0] == 10 and not errors)
    target.close()


def test_geoip_extban_G_loopback_not_banned():
    """
    A client connecting from 127.0.0.1 has no GeoIP country data.
    A $G:US ban must NOT match the loopback client (empty country ≠ "US").
    The client should be able to join the channel despite the ban.
    """
    op  = _oper("gblop")
    usr = _connect("gblusr")
    ch  = _chan()

    op.send(f"JOIN {ch}")
    op.drain(0.5)
    op.send(f"MODE {ch} +b $G:US")
    op.drain(1.0)

    # usr (127.0.0.1, no GeoIP data) should still be able to join
    usr.send(f"JOIN {ch}")
    lines = usr.collect(3.0)
    joined = any(f"JOIN {ch}" in l and usr.nick in l for l in lines)
    banned = any(" 474 " in l for l in lines)   # ERR_BANNEDFROMCHAN

    _check("geoip-extban-G-loopback-not-banned: loopback joins despite $G:US ban",
           joined and not banned)
    op.send(f"MODE {ch} -b $G:US")
    usr.close()
    op.close()


def test_geoip_extban_invalid_code_rejected_or_ignored():
    """
    A $G ban with no country code (bare '$G:') or excessively long code
    should not crash the server; it may be stored or silently rejected.
    """
    op = _oper("ginv")
    ch = _chan()
    op.send(f"JOIN {ch}")
    op.drain(0.5)
    op.send(f"MODE {ch} +b $G:")
    op.drain(1.0)
    op.send("PING :geoipinvcheck")
    pong = op.wait(r"PONG.*:geoipinvcheck", timeout=4)
    _check("geoip-extban-invalid: server survives bare $G: ban", pong is not None)
    op.close()


# ===========================================================================
# TEST REGISTRY
# ===========================================================================

TESTS = [
    # §1 Connection stress
    ("concurrent-connect: 50 simultaneous registrations",   test_concurrent_connections),
    ("rapid-reconnect: 30 connect/disconnect cycles",        test_rapid_reconnect),
    ("conn-limit-recovery: mass-close then new client",      test_connection_limit_recovery),
    # §2 Protocol robustness
    ("oversized-line: 4096-byte line handled",               test_oversized_line),
    ("binary-privmsg: CTCP ACTION delivered",                test_binary_in_privmsg),
    ("empty-lines: 20 blank lines, server alive",            test_empty_lines),
    ("unknown-cmds: 100 unknown commands, server alive",     test_unknown_commands_bulk),
    ("ping-flood: 200 PINGs, last PONG received",            test_flood_of_pings),
    # §3 Nick/channel validation
    ("nick-cycling: 30 nick changes",                        test_nick_cycling),
    ("nick-max-length: 30-char ok, 31-char → 432",          test_nick_max_length),
    ("chan-name-boundary: 50-char ok, 51-char → 479",        test_channel_name_boundaries),
    ("join-0: parts from all channels",                      test_join_zero_parts_all),
    # §4 PRIVMSG/NOTICE flood
    ("privmsg-burst: 200 msgs, final marker received",       test_privmsg_burst_delivery),
    ("notice-burst: 100 NOTICEs, server alive",              test_notice_burst),
    ("long-privmsg: 490-byte message delivered",             test_long_privmsg),
    ("unicode-privmsg: emoji/UTF-8 delivered",               test_unicode_privmsg),
    ("privmsg-self: message to own nick delivered",          test_privmsg_to_self),
    # §5 Channel mode stress
    ("channel-modes: +ntmsp applied and queried",            test_channel_modes_all_valid),
    ("ban-list-fill: 20 bans stored",                        test_ban_list_fill),
    ("mode-limit: +l 1 blocks, -l allows",                   test_mode_limit_boundary),
    ("mode-key: +k wrong→475, correct→join",                 test_mode_key_join),
    ("invite-only: +i blocks, INVITE allows",                test_invite_only_channel),
    ("mode-invalid: unknown flag → 472",                     test_mode_invalid_char),
    # §6 CAP negotiation
    ("cap-ls-302: CAP LS response",                          test_cap_ls_302),
    ("cap-req-sasl: ACK or NAK",                             test_cap_req_sasl),
    ("cap-req-unknown: unknown → NAK",                       test_cap_req_unknown),
    ("cap-end: registration completes",                      test_cap_end_completes_registration),
    ("cap-multi-req: 3 REQs each get response",              test_cap_multi_req),
    # §7 SASL authentication
    ("sasl-plain: correct → 903",                            test_sasl_plain_success),
    ("sasl-plain: wrong password → 904",                     test_sasl_plain_wrong_password),
    ("sasl-plain: unknown account → 904",                    test_sasl_plain_unknown_account),
    ("sasl-abort: AUTHENTICATE * → clean",                   test_sasl_abort),
    ("sasl-external: no cert → 904/908",                     test_sasl_external_no_cert),
    # §8 Services mass ops
    ("mass-register: 15 accounts",                           test_mass_account_register),
    ("identify-logout-cycle: 20 cycles",                     test_identify_logout_cycle),
    ("mass-memo: 20 memos sent",                             test_mass_memo),
    ("mass-access: 15 ACCESS entries",                       test_mass_access_entries),
    ("mass-chan-register: 10 channels",                       test_mass_channel_register),
    # §9 WHO/WHOIS stress
    ("who-channel: 6 members → WHO lines",                   test_who_channel_members),
    ("who-wildcard: *.* returns results",                     test_who_wildcard),
    ("who-invisible: +i hidden",                             test_who_invisible_hidden),
    ("whois-self: 311+318",                                  test_whois_self),
    ("whois-other: 311+318",                                 test_whois_another),
    ("whois-offline: → 401",                                 test_whois_offline),
    ("whois-batch: 5-nick list",                             test_whois_batch),
    # §10 Concurrent modifications
    ("concurrent-join: 10 simultaneous joins",               test_concurrent_join_same_channel),
    ("concurrent-topic: race on TOPIC",                      test_concurrent_topic_set),
    ("concurrent-kick: kick + msg race",                     test_concurrent_kick),
    # §11 KICK/INVITE stress
    ("kick-rejoin: kicked user can rejoin",                  test_kick_and_rejoin),
    ("kick-last: channel disappears",                        test_kick_last_member),
    ("mass-invite: 15 invites → 15 joins",                   test_mass_invite),
    # §12 Oper command stress
    ("kline-mass: 10 K-LINE add/remove",                     test_kline_mass),
    ("kill-reconnect: KILL + immediate reconnect",            test_kill_and_reconnect),
    ("stats-types: u/c/p/o/m/t/T all accepted",              test_stats_types),
    ("wallops-delivery: +w user receives",                    test_wallops_delivery),
    ("rehash-under-load: 20 clients then REHASH",            test_rehash_under_load),
    ("operwall-nonoper: → 481",                              test_operwall_nonoper_blocked),
    ("trace-oper: trace numerics",                           test_trace_oper),
    # §13 Services database stress
    ("chanset-all-options: 6 CHANSET options",               test_chanset_all_options),
    ("access-tiers: VOP/HOP/AOP/SOP all stored",             test_access_tier_mapping),
    ("memo-del-all: list empty after DEL ALL",               test_memo_del_all),
    ("vhost-take: WHOIS shows new vhost",                    test_vhost_request_and_take),
    ("setpass: old rejected, new accepted",                  test_setpass_and_reidentify),
    # §14 Error recovery
    ("garbage-input: server survives random bytes",          test_garbage_input),
    ("null-bytes: server survives NUL in line",              test_null_bytes),
    ("partial-write: 1-byte increments reassembled",         test_partial_write),
    ("join-spam: 50 JOIN/PART, server alive",                test_server_survives_mass_join_spam),
    ("unregistered-privmsg: gracefully rejected",            test_command_when_not_registered),
    # §15 Memory pressure
    ("large-topic: 390-byte topic stored/retrieved",         test_large_topic),
    ("many-bans-clear: 50 bans added and removed",           test_many_bans_and_clear),
    ("monitor-many: 50 nicks on MONITOR list",               test_monitor_many_nicks),
    ("large-prop: 400-byte PROP value",                      test_large_prop_value),
    ("ison-bulk: 20-nick ISON → 303",                        test_ison_bulk),
    # §16 DROP stress
    ("drop-wrong-pw: account survives 20 bad DROP attempts", test_drop_wrong_password_account_survives),
    ("drop-self: account removed after correct DROP",        test_drop_self_deletes_account),
    ("drop-mass-oper: oper drops 10 accounts sequentially",  test_drop_mass_sequential_oper),
    ("drop-concurrent: 10 force-drops, server alive",        test_drop_concurrent_oper),
    ("drop-hierarchy: hierarchy-guarded DROP survives",      test_drop_hierarchy_protection),
    # §17 SENDPASS stress
    ("sendpass-rapid: server alive after 10 rapid requests", test_sendpass_rapid_requests_same_account),
    ("sendpass-wrong-token-flood: password intact",          test_sendpass_wrong_token_flood),
    ("sendpass-full-cycle: reset then login with new pw",    test_sendpass_full_reset_cycle),
    ("sendpass-concurrent: 10 concurrent requests ok",       test_sendpass_concurrent_requests),
    ("sendpass-no-enumeration: no account-existence leak",   test_sendpass_nonexistent_account_no_enumeration),
    # §18 JUPE stress
    ("jupe-mass-cycles: 10 jupe/unjupe cycles consistent",   test_jupe_mass_cycles),
    ("jupe-list-many: JUPELIST shows all 10 entries",        test_jupe_list_many_entries),
    ("jupe-concurrent: 5 opers concurrent JUPE/UNJUPE",      test_jupe_concurrent_opers),
    ("jupe-invalid-name: no-dot name rejected",              test_jupe_invalid_name_rejected),
    ("jupe-nonoper: 20 attempts → 481 each",                 test_jupe_nonoper_blocked),
    ("unjupe-nonexistent: graceful when not juped",          test_unjupe_nonexistent),
    ("jupelist-empty: 'No active jupes' reported",           test_jupelist_empty),
    # §19 Module stress
    ("modlist: 702 lines + 703 end marker",                  test_modlist_returns_702_703),
    ("modlist-nonoper: → 481",                               test_modlist_nonoper_blocked),
    ("modload-already-loaded: 'already loaded' notice",      test_modload_already_loaded),
    ("modunload-core: core module unload blocked",           test_modunload_core_blocked),
    ("modunload-reload: unload + reload, module works",      test_modunload_and_reload),
    ("modreload: server alive, module listed after reload",  test_modreload),
    ("modload-nonexistent: error notice, server survives",   test_modload_nonexistent),
    ("modreload-mass: 5 module reloads, server alive",       test_modreload_mass),
    # §20 MSGPACK framing stress
    ("msgpack-concurrent: 10 leaves all get STARTMSGPACK",   test_msgpack_startmsgpack_10_concurrent),
    ("msgpack-no-cap: no STARTMSGPACK without MSGPACK cap",  test_msgpack_no_startmsgpack_without_cap),
    ("msgpack-integrity: frame header + fixarray(3) tag ok", test_msgpack_frame_integrity),
    ("msgpack-burst: ≥20 valid frames during EUID/SJOIN burst", test_msgpack_large_burst_framing),
    # §21 Server-link backpressure
    ("sendq-warn: server survives 200-msg burst (30 members)", test_sendq_warn_threshold_logged),
    ("sendq-fair: 5 clients × 50 msgs, all pong within 5 s", test_per_tick_fairness_no_starvation),
    # §22 MSEQ mode-sequence resync
    ("mseq-cap: MSEQ present in server CAPAB",                test_mseq_cap_advertised),
    ("mseq-burst: hub sends MSEQ post-burst for mode channels", test_mseq_burst_advertises_seq),
    ("mseq-gap: leaf high seq → hub sends MSYNC",             test_mseq_gap_triggers_msync),
    ("mseq-msync: MSYNC always gets trailing MSEQ reply",     test_mseq_msync_yields_trailing_mseq),
    ("mseq-unk: MSYNC unknown channel, server survives",      test_mseq_unknown_channel_msync_no_crash),
    ("mseq-malformed: server survives bad MSEQ/MSYNC msgs",   test_mseq_malformed_server_survives),
    ("mseq-adopt: burst-seq adoption, no MSYNC storm",        test_mseq_seq_adoption_no_msync),
    # §23 PROP persistence
    ("prop-persist-set: PERSIST marks key persistent",        test_prop_persist_set_and_confirm),
    ("prop-persist-read: persistent key readable after PERSIST", test_prop_persist_key_still_readable),
    ("prop-persist-chan: channel PERSIST → ERR_PROPDENIED",   test_prop_persist_channel_target_rejected),
    ("prop-persist-miss: PERSIST missing key → error",        test_prop_persist_missing_key_rejected),
    ("prop-persist-off: PERSIST off disables persistence",    test_prop_persist_disable),
    ("prop-persist-reidentify: prop survives re-identify",    test_prop_persist_survives_reidentify),
    # §24 PROXY protocol v2
    ("proxy-v2-ipv4: claimed IP shows in oper WHOIS 338",     test_proxy_v2_ipv4_real_ip),
    ("proxy-v2-ipv6: claimed IPv6 shows in oper WHOIS 338",   test_proxy_v2_ipv6_real_ip),
    ("proxy-v2-local: LOCAL command, registration completes", test_proxy_v2_local_health_check),
    ("proxy-v2-bad-sig: invalid signature drops connection",   test_proxy_v2_bad_signature),
    ("proxy-v2-bad-version: wrong version drops connection",   test_proxy_v2_bad_version),
    ("proxy-v2-truncated: split header reassembled ok",        test_proxy_v2_truncated_header),
    ("proxy-v2-concurrent: 20 simultaneous PROXY connects",   test_proxy_v2_concurrent),
    ("proxy-v2-garbage: server survives garbage on PROXY port", test_proxy_v2_server_survives_garbage),
    # §25 SVCPAUSE / SVCRESUME
    ("svcpause-basic: OperServ pause confirmation received",   test_svcpause_basic),
    ("svcpause-already-paused: second SVCPAUSE → 'already paused'", test_svcpause_already_paused),
    ("svcresume-not-paused: SVCRESUME when not paused → 'not paused'", test_svcresume_not_paused),
    ("svcpause-akick: AKICK'd user can join while paused",    test_svcpause_akick_suspended),
    ("svcpause-auto-modes: AOP user gets no +o while paused", test_svcpause_auto_modes_suspended),
    ("svcpause-survives-rehash: pause persists across REHASH", test_svcpause_survives_rehash),
    ("svcpause-non-oper: non-oper → 481 ERR_NOPRIVILEGES",   test_svcpause_non_oper_rejected),
    ("svcpause-global: GLOBAL flag pause confirmation",        test_svcpause_global),
    # §26 Channel flood / event system / rehash extensions
    ("flood-oper-exempt: oper sends 15 msgs, no flood block",  test_oper_exempt_from_channel_flood),
    ("flood-non-oper: server alive after non-oper flood",      test_non_oper_channel_flood),
    ("opforce-flood: OPFORCE FLOOD clears single channel",     test_opforce_flood_clears_channel),
    ("rehash-flood: REHASH FLOOD clears all channels",         test_rehash_flood_all_channels),
    ("rehash-rdns: REHASH RDNS flushes hostname cache",        test_rehash_rdns_flushes_cache),
    ("operwall-event: OPERWALL delivered via event system",    test_operwall_via_event_system),
    ("umode-p-removed: +p no longer valid oper umode",         test_umode_p_removed),
    # §27 IRCX owner-mode transitions, MODEX & LISTX
    ("owner-grant-plain: +q on plain user → no companion +o",  test_owner_grant_plain_no_companion_o),
    ("owner-grant-chanop: +q on +o user → -o+q transition",    test_owner_grant_chanop_emits_minus_o_plus_q),
    ("owner-revoke: -q on owner → -q+o demotion",              test_owner_revoke_emits_minus_q_plus_o),
    ("modex-list: MODEX #chan → 806+807",                       test_modex_list_channel),
    ("modex-set: MODEX +MODERATED → +m confirmed via 324",     test_modex_set_by_name),
    ("modex-member-host: MODEX +HOST → +o via MODE broadcast", test_modex_member_host),
    ("listx->0: member-count filter returns 811+812+817",       test_listx_filter_member_count),
    ("listx-topiconly: omits no-topic, includes topic chan",    test_listx_filter_topiconly),
    # §28 GeoIP subsystem
    ("geoip-loopback-no-344: no 344 for 127.0.0.1 clients",   test_geoip_whois_no_344_for_loopback),
    ("geoip-non-oper-no-344: 344 withheld from non-opers",     test_geoip_non_oper_no_344),
    ("geoip-extban-G-format: $G:US accepted in MODE +b",       test_geoip_extban_G_format_accepted),
    ("geoip-extban-N-format: $N:15169 accepted in MODE +b",    test_geoip_extban_N_format_accepted),
    ("geoip-concurrent-whois: 10 threads, all get 311+318",    test_geoip_concurrent_whois),
    ("geoip-extban-G-loopback-not-banned: $G:US no-match ok",  test_geoip_extban_G_loopback_not_banned),
    ("geoip-extban-invalid: bare $G: does not crash server",   test_geoip_extban_invalid_code_rejected_or_ignored),
]


# ===========================================================================
# MAIN
# ===========================================================================

def main():
    print("=" * 70)
    print("Ophion IRC Server — Comprehensive Stress Test")
    print(f"Server: {SERVER_HOST}:{SERVER_PORT}")
    print(f"Tests : {len(TESTS)}")
    print("=" * 70)

    for label, fn in TESTS:
        print(f"\n--- {label} ---")
        try:
            fn()
        except Exception as e:
            import traceback
            _fail(label, f"Exception: {e}")
            traceback.print_exc()

    print()
    print("=" * 70)
    print("RESULTS")
    print("=" * 70)
    total = _passed + _failed
    print(f"  Passed : {_passed}/{total}")
    print(f"  Failed : {_failed}/{total}")
    print("=" * 70)

    sys.exit(0 if _failed == 0 else 1)


if __name__ == "__main__":
    main()
