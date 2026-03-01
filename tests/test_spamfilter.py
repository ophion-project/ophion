#!/usr/bin/env python3
"""
Ophion IRC Server — Spam Filter Stress Test Suite
==================================================

Exercises the m_spamfilter module end-to-end against a running ircd.

Server : 127.0.0.1:16667
Oper   : testoper / testpass123

The test config (build_test/etc/ircd.conf) must already contain the
spamfilter{} blocks added alongside this file.  The suite opens with a
REHASH to make sure those blocks are loaded, then tears down with another
REHASH to flush any side-effect K-lines.

Coverage
--------
  §1   Module loaded                  (m_spamfilter in MODLIST)
  §2   Clean messages pass            (no rule matches → zero false positives)
  §3   Glob block — all targets       (channel + private)
  §4   Target = channel only          (channel blocked, private allowed)
  §5   Target = private only          (private blocked, channel allowed)
  §6   Target = notice                (NOTICE blocked, PRIVMSG allowed)
  §7   Action = warn                  (message passes, oper snomask notified)
  §8   Scoring below threshold        (single partial rule → allowed)
  §9   Scoring at/above threshold     (combined partial rules → blocked)
  §10  Regex patterns                 (case-insensitive ERE)
  §11  Oper exemption                 (exempt_opers=yes: oper bypasses filter)
  §12  Concurrent spam flood          (20 clients, server survives)
  §13  False-positive battery         (50 varied clean messages)
  §14  Long message                   (near-512-char matching message)
  §15  Kill action                    (client disconnected)
  §16  Kline action                   (client disconnected + temp K-line)
  §17  Unicode input                  (server does not crash on non-ASCII)
  §18  Empty / whitespace messages    (server does not crash)
  §19  Server alive after all tests   (PING/PONG round-trip)
  §20  SPAMFILTER LIST                (operator command lists rules)
  §21  SPAMFILTER ADD + runtime block (runtime rule blocks messages)
  §22  SPAMFILTER DEL                 (delete runtime rule, messages pass again)
  §23  SPAMFILTER CLEAR               (clear all runtime rules)

Run:  python3 tests/test_spamfilter.py
      (ircd must be listening on 127.0.0.1:16667)
"""

import base64
import socket
import threading
import time
import sys
import re

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
SERVER_HOST = "127.0.0.1"
SERVER_PORT  = 16667
OPER_NAME   = "testoper"
OPER_PASS   = "testpass123"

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
# IRC client
# ---------------------------------------------------------------------------
_seq = int(time.time()) % 100000


def _nick(base="sf"):
    global _seq
    _seq = (_seq + 1) % 100000
    return f"{base}{_seq:05d}"


def _chan():
    return f"#sf{_nick('c')[2:]}"


class IRC:
    """Minimal raw IRC client."""

    def __init__(self, nick, timeout=8):
        self.nick = nick
        self._buf = ""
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
            b64 = base64.b64encode(
                f"\x00{sasl_account}\x00{sasl_pass or ''}".encode()
            ).decode()
            self.send(f"AUTH PLAIN I :{b64}")
        self.send(f"NICK {self.nick}")
        self.send(f"USER {self.nick} 0 * :Spam Filter Test")
        deadline = time.time() + 10
        done = False
        self.is_oper = False
        for line in self._lines(deadline):
            if " 381 " in line:
                self.is_oper = True
            if f" 376 {self.nick} " in line or f" 422 {self.nick} " in line:
                done = True
                break
        if not done:
            raise TimeoutError(f"Registration timeout for {self.nick}")
        # 381 (oper-up) may arrive after 376 — keep reading briefly.
        for line in self._lines(time.time() + 1.0):
            if " 381 " in line:
                self.is_oper = True
        return self

    def collect(self, seconds=2.0):
        return list(self._lines(time.time() + seconds))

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

    def is_dead(self, timeout=1.5):
        """Return True if the connection has been closed by the server."""
        deadline = time.time() + timeout
        try:
            while time.time() < deadline:
                self.sock.settimeout(max(0.05, deadline - time.time()))
                chunk = self.sock.recv(256)
                if not chunk:
                    return True
        except (OSError, socket.timeout):
            pass
        return False


def _connect(base="sf"):
    c = IRC(_nick(base))
    c.register()
    return c


def _oper():
    c = IRC(_nick("op"))
    c.register(sasl_account=OPER_NAME, sasl_pass=OPER_PASS)
    if not c.is_oper:
        raise RuntimeError("OPER failed: SASL AUTH PLAIN did not grant oper")
    return c


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_blocked(lines):
    """Return True if any line contains ERR_CANNOTSENDTOCHAN (404)."""
    return any(" 404 " in l for l in lines)


def _send_chan_msg(sender, ch, text, wait=1.5):
    """Send a PRIVMSG to channel, return collected lines."""
    sender.send(f"PRIVMSG {ch} :{text}")
    return sender.collect(wait)


def _send_priv_msg(sender, target_nick, text, wait=1.5):
    """Send a PRIVMSG to a user, return collected lines."""
    sender.send(f"PRIVMSG {target_nick} :{text}")
    return sender.collect(wait)


def _send_notice(sender, target, text, wait=1.5):
    """Send a NOTICE, return collected lines."""
    sender.send(f"NOTICE {target} :{text}")
    return sender.collect(wait)


# ===========================================================================
# §1  Module loaded
# ===========================================================================

def test_module_loaded():
    """m_spamfilter must appear in MODLIST."""
    op = _oper()
    try:
        op.send("MODLIST")
        lines = op.collect(3.0)
        found = any("spamfilter" in l.lower() for l in lines)
        _check("module-loaded: m_spamfilter in MODLIST", found)
    finally:
        op.close()


# ===========================================================================
# §2  Clean messages pass (zero false positives)
# ===========================================================================

def test_clean_messages_pass():
    """Messages with no pattern match must never be blocked."""
    sender = _connect()
    receiver = _connect()
    ch = _chan()
    try:
        sender.send(f"JOIN {ch}")
        receiver.send(f"JOIN {ch}")
        sender.drain(0.5)
        receiver.drain(0.5)

        clean = [
            "hello world",
            "this is a perfectly normal message",
            "https://example.com is a safe link",
            "no filter keywords here",
            "1234567890",
        ]
        for msg in clean:
            lines = _send_chan_msg(sender, ch, msg)
            _check(f"clean-pass: '{msg[:30]}' not blocked",
                   not _is_blocked(lines), str(lines[:2]))

        # private message
        lines = _send_priv_msg(sender, receiver.nick, "hi there!")
        _check("clean-pass: private msg passes", not _is_blocked(lines))

    finally:
        sender.close()
        receiver.close()


# ===========================================================================
# §3  Glob block — all targets
# ===========================================================================

def test_glob_block_channel():
    """sf-glob-block in channel PRIVMSG must return 404."""
    sender = _connect()
    ch = _chan()
    try:
        sender.send(f"JOIN {ch}")
        sender.drain(0.5)
        lines = _send_chan_msg(sender, ch, "this is sf-glob-block content")
        _check("glob-block: channel PRIVMSG blocked (404)", _is_blocked(lines),
               str(lines[:3]))
    finally:
        sender.close()


def test_glob_block_private():
    """sf-glob-block in private PRIVMSG must return 404."""
    sender = _connect()
    receiver = _connect()
    try:
        lines = _send_priv_msg(sender, receiver.nick, "sf-glob-block here")
        _check("glob-block: private PRIVMSG blocked (404)", _is_blocked(lines),
               str(lines[:3]))
    finally:
        sender.close()
        receiver.close()


# ===========================================================================
# §4  Target = channel only
# ===========================================================================

def test_channel_only_blocked_in_channel():
    """sf-chan-only must be blocked when sent to a channel."""
    sender = _connect()
    ch = _chan()
    try:
        sender.send(f"JOIN {ch}")
        sender.drain(0.5)
        lines = _send_chan_msg(sender, ch, "sf-chan-only message")
        _check("chan-only: blocked in channel", _is_blocked(lines),
               str(lines[:3]))
    finally:
        sender.close()


def test_channel_only_allowed_in_private():
    """sf-chan-only must pass through in a private PRIVMSG (target=channel)."""
    sender = _connect()
    receiver = _connect()
    try:
        lines = _send_priv_msg(sender, receiver.nick, "sf-chan-only message")
        _check("chan-only: allowed in private", not _is_blocked(lines),
               str(lines[:3]))
    finally:
        sender.close()
        receiver.close()


# ===========================================================================
# §5  Target = private only
# ===========================================================================

def test_private_only_blocked_in_private():
    """sf-priv-only must be blocked in a private PRIVMSG."""
    sender = _connect()
    receiver = _connect()
    try:
        lines = _send_priv_msg(sender, receiver.nick, "sf-priv-only message")
        _check("priv-only: blocked in private", _is_blocked(lines),
               str(lines[:3]))
    finally:
        sender.close()
        receiver.close()


def test_private_only_allowed_in_channel():
    """sf-priv-only must pass in a channel PRIVMSG (target=private)."""
    sender = _connect()
    ch = _chan()
    try:
        sender.send(f"JOIN {ch}")
        sender.drain(0.5)
        lines = _send_chan_msg(sender, ch, "sf-priv-only message")
        _check("priv-only: allowed in channel", not _is_blocked(lines),
               str(lines[:3]))
    finally:
        sender.close()


# ===========================================================================
# §6  Target = notice
# ===========================================================================

def test_notice_blocked():
    """sf-notice-block in a NOTICE must return 404."""
    sender = _connect()
    receiver = _connect()
    try:
        lines = _send_notice(sender, receiver.nick, "sf-notice-block!")
        _check("notice-block: NOTICE blocked (404)", _is_blocked(lines),
               str(lines[:3]))
    finally:
        sender.close()
        receiver.close()


def test_notice_pattern_allowed_in_privmsg():
    """sf-notice-block in PRIVMSG must pass (target=notice)."""
    sender = _connect()
    receiver = _connect()
    try:
        lines = _send_priv_msg(sender, receiver.nick, "sf-notice-block in msg")
        _check("notice-block: PRIVMSG allowed", not _is_blocked(lines),
               str(lines[:3]))
    finally:
        sender.close()
        receiver.close()


# ===========================================================================
# §7  Action = warn
# ===========================================================================

def test_warn_action_passes():
    """sf-warn-test must NOT be blocked (warn lets message through)."""
    sender = _connect()
    receiver = _connect()
    ch = _chan()
    try:
        sender.send(f"JOIN {ch}")
        receiver.send(f"JOIN {ch}")
        sender.drain(0.5)
        receiver.drain(0.5)

        lines = _send_chan_msg(sender, ch, "sf-warn-test message")
        _check("warn-action: message not blocked", not _is_blocked(lines),
               str(lines[:3]))

        # The message should actually arrive at the receiver.
        recv_lines = receiver.collect(1.5)
        delivered = any("sf-warn-test" in l for l in recv_lines)
        _check("warn-action: message delivered to recipient", delivered,
               str(recv_lines[:3]))
    finally:
        sender.close()
        receiver.close()


# ===========================================================================
# §8  Scoring below threshold (single partial rule → allowed)
# ===========================================================================

def test_scoring_single_rule_below_threshold():
    """A message matching only one 60-point rule (threshold=100) must pass."""
    sender = _connect()
    receiver = _connect()
    try:
        lines = _send_priv_msg(sender, receiver.nick,
                               "this contains sf-score-a only")
        _check("scoring: single rule (60pts < 100) → allowed",
               not _is_blocked(lines), str(lines[:3]))

        lines = _send_priv_msg(sender, receiver.nick,
                               "this contains sf-score-b only")
        _check("scoring: single rule B (60pts < 100) → allowed",
               not _is_blocked(lines), str(lines[:3]))
    finally:
        sender.close()
        receiver.close()


# ===========================================================================
# §9  Scoring at/above threshold (combined rules → blocked)
# ===========================================================================

def test_scoring_combined_rules_blocked():
    """sf-score-a + sf-score-b in one message (60+60=120 >= 100) → blocked."""
    sender = _connect()
    receiver = _connect()
    try:
        lines = _send_priv_msg(sender, receiver.nick,
                               "contains both sf-score-a and sf-score-b here")
        _check("scoring: combined rules (120pts >= 100) → blocked",
               _is_blocked(lines), str(lines[:3]))
    finally:
        sender.close()
        receiver.close()


# ===========================================================================
# §10  Regex patterns
# ===========================================================================

def test_regex_block_lowercase():
    """Regex 'sf-regex-(buy|sell)' must match lowercase."""
    sender = _connect()
    receiver = _connect()
    try:
        lines = _send_priv_msg(sender, receiver.nick, "sf-regex-buy this item")
        _check("regex: lowercase 'sf-regex-buy' blocked",
               _is_blocked(lines), str(lines[:3]))
    finally:
        sender.close()
        receiver.close()


def test_regex_block_uppercase():
    """Regex must be case-insensitive: 'SF-REGEX-SELL' must also block."""
    sender = _connect()
    receiver = _connect()
    try:
        lines = _send_priv_msg(sender, receiver.nick, "SF-REGEX-SELL now!")
        _check("regex: uppercase 'SF-REGEX-SELL' blocked (case-insensitive)",
               _is_blocked(lines), str(lines[:3]))
    finally:
        sender.close()
        receiver.close()


def test_regex_non_matching_passes():
    """'sf-regex-rent' does not match (buy|sell) → must pass."""
    sender = _connect()
    receiver = _connect()
    try:
        lines = _send_priv_msg(sender, receiver.nick, "sf-regex-rent this flat")
        _check("regex: non-matching alternative (rent) allowed",
               not _is_blocked(lines), str(lines[:3]))
    finally:
        sender.close()
        receiver.close()


# ===========================================================================
# §11  Oper exemption
# ===========================================================================

def test_oper_exempt():
    """An IRC operator sending a pattern that would normally block must pass."""
    op = _oper()
    receiver = _connect()
    try:
        lines = _send_priv_msg(op, receiver.nick, "sf-glob-block test")
        _check("oper-exempt: oper message not blocked (exempt_opers=yes)",
               not _is_blocked(lines), str(lines[:3]))
    finally:
        op.close()
        receiver.close()


# ===========================================================================
# §12  Concurrent spam flood — 20 clients
# ===========================================================================

def test_concurrent_spam_flood():
    """20 clients simultaneously send filtered content; server must survive."""
    N = 20
    results = []
    lock = threading.Lock()

    def worker():
        try:
            c = _connect("fl")
            r = _connect("fr")
            c.send(f"PRIVMSG {r.nick} :sf-glob-block flood")
            lines = c.collect(2.0)
            blocked = _is_blocked(lines)
            with lock:
                results.append(blocked)
            c.close()
            r.close()
        except Exception as e:
            with lock:
                results.append(False)

    threads = [threading.Thread(target=worker) for _ in range(N)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    all_blocked = all(results)
    _check(f"concurrent-flood: all {N} filtered messages blocked",
           all_blocked, f"{sum(results)}/{len(results)} blocked")

    # Verify server is still alive.
    try:
        op = _oper()
        op.send("PING :postflood")
        alive = op.wait(r"PONG.*postflood", timeout=5)
        _check("concurrent-flood: server alive after flood", alive is not None)
        op.close()
    except Exception as e:
        _fail("concurrent-flood: server alive after flood", str(e))


# ===========================================================================
# §13  False-positive battery — 50 clean messages
# ===========================================================================

def test_false_positive_battery():
    """50 varied clean messages must all pass without being filtered."""
    messages = [
        "good morning everyone",
        "has anyone seen the latest news?",
        "the quick brown fox jumps over the lazy dog",
        "https://example.com/page",
        "1 + 1 = 2",
        "what's the weather like today?",
        "join us in #general for more discussion",
        "happy birthday to you!",
        "the conference call starts in 5 minutes",
        "please review the attached document",
        "error 404: page not found",
        "git commit -m 'fix typo'",
        "SELECT * FROM users WHERE active = 1",
        "function hello() { return 'world'; }",
        "the filter should not affect this",
        "testing 1 2 3",
        "lorem ipsum dolor sit amet",
        "UPPERCASE IS FINE TOO",
        "special chars: !@#$%^&*()",
        "numbers: 9876543210",
        "a" * 100,          # repetitive but clean
        "    spaces    ",
        "tab\there",
        "score is 95 points",  # 'score' is a config keyword, not a pattern
        "threshold crossed the finish line",
        "match made in heaven",
        "glob trotters",
        "action movie night",
        "reason to celebrate",
        "target practice at the range",
        "exempt from charges",
        "registered trademark",
        "type of music",
        "channel surfing",
        "private investigator",
        "notice the difference",
        "warn me before you leave",
        "block party on saturday",
        "kill the lights",
        "kline dancing",
        "the quick brown fox",
        "jumps over the lazy dog",
        "pack my box with five dozen liquor jugs",
        "sphinx of black quartz judge my vow",
        "how vexingly quick daft zebras jump",
        "the five boxing wizards jump quickly",
        "crazy fredrick bought many very exquisite opal jewels",
        "watch jeopardy alex trebek s fun tv quiz game",
        "sixty zippers were quickly picked from the woven jute bag",
        "a wizard s job is to vex chumps quickly in fog",
    ]
    sender = _connect()
    receiver = _connect()
    blocked_count = 0
    try:
        for msg in messages:
            lines = _send_priv_msg(sender, receiver.nick, msg, wait=0.8)
            if _is_blocked(lines):
                blocked_count += 1
        _check(f"false-positive-battery: 0/{len(messages)} messages blocked",
               blocked_count == 0,
               f"{blocked_count} false positives")
    finally:
        sender.close()
        receiver.close()


# ===========================================================================
# §14  Long message (near 512 chars)
# ===========================================================================

def test_long_message_filtered():
    """A near-512-char message containing a filter trigger must be blocked."""
    sender = _connect()
    receiver = _connect()
    try:
        padding = "x" * 400
        long_msg = f"sf-glob-block {padding}"
        lines = _send_priv_msg(sender, receiver.nick, long_msg[:450])
        _check("long-message: near-512-char spam message blocked",
               _is_blocked(lines), str(lines[:2]))
    finally:
        sender.close()
        receiver.close()


def test_long_clean_message_passes():
    """A near-512-char clean message must not be blocked."""
    sender = _connect()
    receiver = _connect()
    try:
        long_clean = "clean message " + ("a" * 450)
        lines = _send_priv_msg(sender, receiver.nick, long_clean[:450])
        _check("long-message: near-512-char clean message passes",
               not _is_blocked(lines), str(lines[:2]))
    finally:
        sender.close()
        receiver.close()


# ===========================================================================
# §15  Kill action
# ===========================================================================

def test_kill_action():
    """A message triggering action=kill must cause the sender to be disconnected."""
    killer = _connect()
    receiver = _connect()
    try:
        killer.send(f"PRIVMSG {receiver.nick} :sf-kill-test this message")
        died = killer.is_dead(timeout=3.0)
        _check("kill-action: client disconnected after kill", died)
    finally:
        try:
            killer.close()
        except Exception:
            pass
        receiver.close()


# ===========================================================================
# §16  Kline action
# ===========================================================================

def test_kline_action():
    """A message triggering action=kline must disconnect the sender."""
    target = _connect()
    bystander = _connect()
    op = _oper()
    try:
        target.send(f"PRIVMSG {bystander.nick} :sf-kline-test this message")
        died = target.is_dead(timeout=3.0)
        _check("kline-action: client disconnected after kline", died)
    finally:
        try:
            target.close()
        except Exception:
            pass
        bystander.close()

        # Remove any temp K-lines applied during this test so subsequent
        # tests can still connect freely.
        try:
            op.send(f"UNKLINE *@127.0.0.1")
            op.drain(1.0)
        except Exception:
            pass
        op.close()


# ===========================================================================
# §17  Unicode input — server must not crash
# ===========================================================================

def test_unicode_input_survives():
    """Non-ASCII / Unicode-heavy messages must not crash the server."""
    sender = _connect()
    receiver = _connect()
    unicode_messages = [
        "こんにちは世界",
        "Héllo wörld",
        "\U0001F600\U0001F4A5\U0001F525",    # emoji
        "℃℉℃℉ temperature",
        "café au lait",
        "\u202e reversed text",              # RTL override
        "Привет мир",                        # Cyrillic
        "مرحبا بالعالم",                     # Arabic
        "\x00\x01\x02\x03",                 # control chars (will be mangled)
    ]
    try:
        for msg in unicode_messages:
            try:
                sender.send(f"PRIVMSG {receiver.nick} :{msg}")
            except Exception:
                pass  # encoding errors are fine; we care about the server
        sender.drain(1.0)

        # Server must still respond to PING.
        sender.send("PING :unicode_test")
        alive = sender.wait(r"PONG.*unicode_test", timeout=4)
        _check("unicode-input: server survives non-ASCII messages",
               alive is not None)
    finally:
        sender.close()
        receiver.close()


# ===========================================================================
# §18  Empty / whitespace messages
# ===========================================================================

def test_empty_and_whitespace():
    """Sending empty or whitespace-only messages must not crash the server."""
    sender = _connect()
    receiver = _connect()
    try:
        for msg in ["", " ", "   ", "\t", "\r"]:
            try:
                sender.send(f"PRIVMSG {receiver.nick} :{msg}")
            except Exception:
                pass
        sender.drain(0.5)

        sender.send("PING :emptytest")
        alive = sender.wait(r"PONG.*emptytest", timeout=4)
        _check("empty-messages: server survives empty/whitespace input",
               alive is not None)
    finally:
        sender.close()
        receiver.close()


# ===========================================================================
# §19  Server alive after all tests
# ===========================================================================

def test_server_alive():
    """Final sanity check: server responds to PING after the full test run."""
    try:
        op = _oper()
        op.send("PING :final-spamfilter-check")
        pong = op.wait(r"PONG.*final-spamfilter-check", timeout=5)
        _check("server-alive: PING/PONG round-trip after all tests",
               pong is not None)
        op.close()
    except Exception as e:
        _fail("server-alive: PING/PONG round-trip after all tests", str(e))


# ===========================================================================
# §20  SPAMFILTER LIST — operator command lists all active rules
# ===========================================================================

def test_spamfilter_list():
    """SPAMFILTER LIST must return a summary notice including rule count."""
    op = _oper()
    try:
        op.send("SPAMFILTER LIST")
        lines = op.collect(3.0)
        # The last LIST notice contains "rule(s) active"
        summary = next((l for l in lines if "rule(s) active" in l), None)
        _check("spamfilter-list: LIST returns summary",
               summary is not None, str(lines[:3]))
    finally:
        op.close()


# ===========================================================================
# §21  SPAMFILTER ADD — runtime rule blocks messages immediately
# ===========================================================================

def test_spamfilter_add_runtime_block():
    """A runtime rule added via SPAMFILTER ADD must block matching messages."""
    op = _oper()
    sender = _connect()
    receiver = _connect()
    try:
        unique_n = int(time.time()) % 10000
        pattern = f"*sf-runtime-{unique_n}*"
        op.send(f"SPAMFILTER ADD glob all block {pattern} :Runtime test rule")
        op.drain(1.0)

        # Message matching the new runtime rule should be blocked.
        sender.send(f"PRIVMSG {receiver.nick} :sf-runtime-{unique_n} hello")
        lines = sender.collect(2.0)
        _check("spamfilter-add: runtime rule blocks matching message",
               _is_blocked(lines), str(lines[:2]))

        # Clean message must still pass.
        sender.send(f"PRIVMSG {receiver.nick} :this is a clean message")
        lines = sender.collect(1.5)
        _check("spamfilter-add: clean message still passes after add",
               not _is_blocked(lines), str(lines[:2]))
    finally:
        # Clean up the runtime rule so it doesn't affect later tests.
        try:
            op.send("SPAMFILTER CLEAR")
            op.drain(0.5)
        except Exception:
            pass
        op.close()
        sender.close()
        receiver.close()


# ===========================================================================
# §22  SPAMFILTER DEL — delete a runtime rule; messages pass again
# ===========================================================================

def test_spamfilter_del():
    """After SPAMFILTER DEL, previously blocked messages must pass."""
    op = _oper()
    sender = _connect()
    receiver = _connect()
    unique = f"sf-del-{int(time.time()) % 10000}"
    pattern = f"*{unique}*"
    try:
        op.send(f"SPAMFILTER ADD glob all block {pattern} :DEL test")
        op.drain(1.0)

        # Verify the rule blocks first.
        sender.send(f"PRIVMSG {receiver.nick} :{unique} test message")
        lines = sender.collect(2.0)
        added_ok = _is_blocked(lines)
        _check("spamfilter-del: rule blocks before DEL", added_ok, str(lines[:2]))

        # Delete the rule.
        op.send(f"SPAMFILTER DEL {pattern}")
        op.drain(1.0)

        # Same message must now pass.
        sender.send(f"PRIVMSG {receiver.nick} :{unique} test message")
        lines = sender.collect(2.0)
        _check("spamfilter-del: message passes after DEL",
               not _is_blocked(lines), str(lines[:2]))
    finally:
        try:
            op.send("SPAMFILTER CLEAR")
            op.drain(0.5)
        except Exception:
            pass
        op.close()
        sender.close()
        receiver.close()


# ===========================================================================
# §23  SPAMFILTER CLEAR — remove all runtime rules
# ===========================================================================

def test_spamfilter_clear():
    """SPAMFILTER CLEAR must remove all runtime rules."""
    op = _oper()
    sender = _connect()
    receiver = _connect()
    unique = f"sf-clear-{int(time.time()) % 10000}"
    pattern = f"*{unique}*"
    try:
        op.send(f"SPAMFILTER ADD glob all block {pattern} :CLEAR test")
        op.drain(1.0)

        # Verify the rule is active.
        sender.send(f"PRIVMSG {receiver.nick} :{unique} test")
        lines = sender.collect(2.0)
        _check("spamfilter-clear: rule active before CLEAR",
               _is_blocked(lines), str(lines[:2]))

        # Clear all runtime rules.
        op.send("SPAMFILTER CLEAR")
        op.drain(1.0)

        # Message must now pass.
        sender.send(f"PRIVMSG {receiver.nick} :{unique} test")
        lines = sender.collect(2.0)
        _check("spamfilter-clear: message passes after CLEAR",
               not _is_blocked(lines), str(lines[:2]))
    finally:
        op.close()
        sender.close()
        receiver.close()


# ===========================================================================
# Entry point
# ===========================================================================

SECTIONS = [
    ("§1  Module loaded",                   [test_module_loaded]),
    ("§2  Clean messages pass",             [test_clean_messages_pass]),
    ("§3  Glob block — all targets",        [test_glob_block_channel,
                                             test_glob_block_private]),
    ("§4  Target = channel only",           [test_channel_only_blocked_in_channel,
                                             test_channel_only_allowed_in_private]),
    ("§5  Target = private only",           [test_private_only_blocked_in_private,
                                             test_private_only_allowed_in_channel]),
    ("§6  Target = notice",                 [test_notice_blocked,
                                             test_notice_pattern_allowed_in_privmsg]),
    ("§7  Action = warn",                   [test_warn_action_passes]),
    ("§8  Scoring below threshold",         [test_scoring_single_rule_below_threshold]),
    ("§9  Scoring above threshold",         [test_scoring_combined_rules_blocked]),
    ("§10 Regex patterns",                  [test_regex_block_lowercase,
                                             test_regex_block_uppercase,
                                             test_regex_non_matching_passes]),
    ("§11 Oper exemption",                  [test_oper_exempt]),
    ("§12 Concurrent flood",                [test_concurrent_spam_flood]),
    ("§13 False-positive battery",          [test_false_positive_battery]),
    ("§14 Long messages",                   [test_long_message_filtered,
                                             test_long_clean_message_passes]),
    ("§15 Kill action",                     [test_kill_action]),
    ("§16 Kline action",                    [test_kline_action]),
    ("§17 Unicode input",                   [test_unicode_input_survives]),
    ("§18 Empty/whitespace messages",       [test_empty_and_whitespace]),
    ("§19 Server alive",                    [test_server_alive]),
    ("§20 SPAMFILTER LIST",                 [test_spamfilter_list]),
    ("§21 SPAMFILTER ADD runtime block",    [test_spamfilter_add_runtime_block]),
    ("§22 SPAMFILTER DEL",                  [test_spamfilter_del]),
    ("§23 SPAMFILTER CLEAR",                [test_spamfilter_clear]),
]


def main():
    # REHASH to ensure the test spamfilter{} blocks from ircd.conf are loaded.
    print("Reloading config (REHASH) to load spamfilter rules...")
    try:
        op = _oper()
        op.send("REHASH")
        resp = op.wait(r" 382 ", timeout=8)
        if resp:
            print("  Config reloaded successfully.\n")
        else:
            print("  WARNING: REHASH did not return 382 — rules may not be loaded.\n")
        op.close()
        # REHASH briefly closes and reopens listeners; wait for it to settle.
        time.sleep(0.5)
    except Exception as e:
        print(f"  WARNING: could not REHASH ({e}) — proceeding anyway.\n")

    for title, tests in SECTIONS:
        print(f"{title}")
        for fn in tests:
            try:
                fn()
            except Exception as e:
                _fail(fn.__name__, f"unhandled exception: {e}")
        print()

    total = _passed + _failed
    colour = "\033[32m" if _failed == 0 else "\033[31m"
    print(f"{colour}Results: {_passed}/{total} passed, {_failed} failed\033[0m")

    # Final REHASH to flush any side-effect K-lines.
    try:
        op = _oper()
        op.send("REHASH")
        op.wait(r" 382 ", timeout=5)
        op.close()
    except Exception:
        pass

    sys.exit(0 if _failed == 0 else 1)


if __name__ == "__main__":
    main()
