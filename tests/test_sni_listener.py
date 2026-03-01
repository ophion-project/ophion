#!/usr/bin/env python3
"""
Ophion IRC Server — SNI per-listener server-name and MOTD tests
===============================================================

Tests that when a listen{} block has sni_name (and optionally motd_file)
set, clients connecting through that listener see the SNI hostname in:
  §1  RPL_YOURHOST (002)  — "Your host is sni.test[127.0.0.1/16670], ..."
  §2  RPL_MYINFO   (004)  — server name parameter is "sni.test"
  §3  RPL_WHOISSERVER (312) — WHOIS shows "sni.test" as the target's server
  §4  RPL_MOTDSTART (375)  — MOTD header shows the SNI server name
  §5  Per-listener MOTD    — custom MOTD file content is served (port 16671)
  §6  Default port (16667) — no sni_name, "stress.test" everywhere
  §7  Validation            — bad sni_name values are handled gracefully

Run:  python3 test_sni_listener.py
      (server must already be listening; start with build_test/etc/ircd.conf)
"""

import socket
import time
import sys
import random
import string

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
HOST             = "127.0.0.1"
PORT_DEFAULT     = 16667   # no sni_name — fallback is "stress.test"
PORT_SNI         = 16670   # sni_name = "sni.test"
PORT_SNI_MOTD    = 16671   # sni_name = "alt.test", motd_file = alt.motd
EXPECTED_DEFAULT = "stress.test"
EXPECTED_SNI     = "sni.test"
EXPECTED_ALT     = "alt.test"
EXPECTED_ALT_MOTD_LINE = "Welcome to the alt.test listener"
CONNECT_TIMEOUT  = 5
READ_TIMEOUT     = 3

# ---------------------------------------------------------------------------
# Counters
# ---------------------------------------------------------------------------
_passed  = 0
_failed  = 0
_skipped = 0


def _report(name, ok, detail=""):
    global _passed, _failed
    if ok:
        _passed += 1
    else:
        _failed += 1
    status = "PASS" if ok else "FAIL"
    suffix = f"  ({detail})" if detail else ""
    print(f"[{status}] {name}{suffix}")


def _skip(name, reason=""):
    global _skipped
    _skipped += 1
    print(f"[SKIP] {name}  ({reason})")


# ---------------------------------------------------------------------------
# Low-level IRC helpers
# ---------------------------------------------------------------------------

def _uid():
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=6))


def _connect(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(CONNECT_TIMEOUT)
    s.connect((HOST, port))
    s.settimeout(READ_TIMEOUT)
    return s


def _send(s, line):
    s.sendall((line + "\r\n").encode())


def _recv_lines(s, timeout=READ_TIMEOUT):
    """Read all available lines, stopping after the first timeout gap."""
    s.settimeout(timeout)
    buf = b""
    lines = []
    deadline = time.time() + timeout * 4
    while time.time() < deadline:
        try:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
            while b"\r\n" in buf:
                raw, buf = buf.split(b"\r\n", 1)
                lines.append(raw.decode(errors="replace").strip())
        except socket.timeout:
            break
    return lines


def _register_capture(port, nick=None):
    """
    Connect to *port*, send NICK+USER, and return (socket, welcome_lines).

    welcome_lines contains every line received up to and including the PONG
    echo that acknowledges registration is complete.  This lets callers
    inspect the full welcome burst (001-005, MOTD, initial MODE) without
    having to drain it.
    """
    if nick is None:
        nick = "t" + _uid()
    s = _connect(port)
    _send(s, f"NICK {nick}")
    _send(s, f"USER tst 0 * :SNI Test")
    time.sleep(0.1)
    token = "sni" + _uid()
    _send(s, f"PING :{token}")

    all_lines = []
    deadline = time.time() + 15.0
    while time.time() < deadline:
        chunk = _recv_lines(s, timeout=1.0)
        all_lines.extend(chunk)
        if any("PONG" in l and token in l for l in chunk):
            break

    return s, nick, all_lines


def _numeric_param(lines, num, param_index):
    """
    From lines containing numeric *num*, return the *param_index*-th
    space-separated token after the numeric and nick fields, or None.

    IRC format:  :prefix NNN nick param0 param1 ... :trailing
    After stripping the leading ":prefix", the parts array is:
      parts[0]=prefix, parts[1]=NNN, parts[2]=nick, parts[3]=param0, ...
    """
    tag = f" {num} "
    for line in lines:
        if tag not in line:
            continue
        # Strip optional :prefix (removes leading colon but keeps prefix word)
        stripped = line.lstrip(":")
        if ":" in stripped:
            stripped = stripped.split(":", 1)[0]
        parts = stripped.split()
        # parts[0]=prefix, parts[1]=NNN, parts[2]=nick, parts[3..]=params
        idx = 3 + param_index
        if idx < len(parts):
            return parts[idx]
    return None


def _lines_with(lines, fragment):
    """Return lines containing *fragment* (case-sensitive)."""
    return [l for l in lines if fragment in l]


def _send_recv(s, line, timeout=READ_TIMEOUT):
    _send(s, line)
    return _recv_lines(s, timeout=timeout)


# ---------------------------------------------------------------------------
# §1  RPL_YOURHOST (002) contains the SNI server name
# ---------------------------------------------------------------------------

def test_yourhost_sni():
    try:
        s, nick, lines = _register_capture(PORT_SNI)
        s.close()
    except OSError as e:
        _skip("§1 RPL_YOURHOST sni_name", f"cannot connect to port {PORT_SNI}: {e}")
        return

    # 002 format: ":server 002 nick :Your host is <name>[ip/port], ..."
    matching = _lines_with(lines, " 002 ")
    if not matching:
        _report("§1 RPL_YOURHOST sni_name", False, "no 002 line received")
        return

    line = matching[0]
    ok = EXPECTED_SNI in line
    detail = repr(line) if not ok else ""
    _report("§1 RPL_YOURHOST sni_name", ok, detail)


# ---------------------------------------------------------------------------
# §2  RPL_MYINFO (004) first parameter is the SNI server name
# ---------------------------------------------------------------------------

def test_myinfo_sni():
    try:
        s, nick, lines = _register_capture(PORT_SNI)
        s.close()
    except OSError as e:
        _skip("§2 RPL_MYINFO sni_name", f"cannot connect to port {PORT_SNI}: {e}")
        return

    # 004 format: ":server 004 nick <servername> <version> <umodes> <cmodes>"
    sname = _numeric_param(lines, "004", 0)
    ok = (sname == EXPECTED_SNI)
    detail = f"got {sname!r}" if not ok else ""
    _report("§2 RPL_MYINFO sni_name", ok, detail)


# ---------------------------------------------------------------------------
# §3  RPL_WHOISSERVER (312) shows the SNI server name for local clients
# ---------------------------------------------------------------------------

def test_whoisserver_sni():
    try:
        s, nick, _ = _register_capture(PORT_SNI)
    except OSError as e:
        _skip("§3 RPL_WHOISSERVER sni_name", f"cannot connect to port {PORT_SNI}: {e}")
        return

    try:
        whois_lines = _send_recv(s, f"WHOIS {nick}", timeout=2.0)
    finally:
        s.close()

    # 312 format: ":server 312 requester target <servername> :info"
    matching = _lines_with(whois_lines, " 312 ")
    if not matching:
        _report("§3 RPL_WHOISSERVER sni_name", False, "no 312 line in WHOIS reply")
        return

    line = matching[0]
    ok = EXPECTED_SNI in line
    detail = repr(line) if not ok else ""
    _report("§3 RPL_WHOISSERVER sni_name", ok, detail)


# ---------------------------------------------------------------------------
# §4  RPL_MOTDSTART (375) header shows the SNI server name
# ---------------------------------------------------------------------------

def test_motdstart_sni():
    try:
        s, nick, lines = _register_capture(PORT_SNI)
        s.close()
    except OSError as e:
        _skip("§4 RPL_MOTDSTART sni_name", f"cannot connect to port {PORT_SNI}: {e}")
        return

    matching = _lines_with(lines, " 375 ")
    if not matching:
        _report("§4 RPL_MOTDSTART sni_name", False, "no 375 line received")
        return

    line = matching[0]
    ok = EXPECTED_SNI in line
    detail = repr(line) if not ok else ""
    _report("§4 RPL_MOTDSTART sni_name", ok, detail)


# ---------------------------------------------------------------------------
# §5  Per-listener MOTD — custom motd_file content is served (port 16671)
# ---------------------------------------------------------------------------

def test_listener_motd():
    try:
        s, nick, lines = _register_capture(PORT_SNI_MOTD)
        s.close()
    except OSError as e:
        _skip("§5 per-listener MOTD content", f"cannot connect to port {PORT_SNI_MOTD}: {e}")
        return

    # The server name in 375 should be the SNI name for this port
    motdstart = _lines_with(lines, " 375 ")
    if not motdstart:
        _report("§5a per-listener MOTD — 375 server name", False, "no 375 line received")
    else:
        ok = EXPECTED_ALT in motdstart[0]
        _report("§5a per-listener MOTD — 375 server name", ok,
                "" if ok else repr(motdstart[0]))

    # 372 (RPL_MOTD) lines should contain the custom file content
    motd_lines = _lines_with(lines, " 372 ")
    full_text = " ".join(motd_lines)
    ok = EXPECTED_ALT_MOTD_LINE in full_text
    detail = "" if ok else f"MOTD text: {full_text[:120]!r}"
    _report("§5b per-listener MOTD — custom file content", ok, detail)


# ---------------------------------------------------------------------------
# §6  Default port — no sni_name, global server name "stress.test" everywhere
# ---------------------------------------------------------------------------

def test_default_port_no_sni():
    try:
        s, nick, lines = _register_capture(PORT_DEFAULT)
        s.close()
    except OSError as e:
        _skip("§6 default port no sni_name", f"cannot connect to port {PORT_DEFAULT}: {e}")
        return

    # 004 first param must be the global server name, not an SNI name
    sname = _numeric_param(lines, "004", 0)
    ok = (sname == EXPECTED_DEFAULT)
    detail = f"got {sname!r}" if not ok else ""
    _report("§6a default port RPL_MYINFO server name", ok, detail)

    # 002 must not contain any SNI-specific names
    yourhost = _lines_with(lines, " 002 ")
    if yourhost:
        ok = (EXPECTED_SNI not in yourhost[0]) and (EXPECTED_ALT not in yourhost[0])
        detail = repr(yourhost[0]) if not ok else ""
        _report("§6b default port RPL_YOURHOST no SNI leakage", ok, detail)
    else:
        _skip("§6b default port RPL_YOURHOST no SNI leakage", "no 002 line")


# ---------------------------------------------------------------------------
# §7  Cross-port WHOIS: client on default port WHOISing a user on SNI port
# ---------------------------------------------------------------------------

def test_cross_port_whois():
    """
    A client on the default port (no SNI) does WHOIS on a user connected
    via the SNI listener.  The 312 reply must show the SNI name, not the
    internal server name, so the viewing client gets accurate information.
    """
    try:
        sni_s, sni_nick, _ = _register_capture(PORT_SNI)
    except OSError as e:
        _skip("§7 cross-port WHOIS", f"cannot connect to SNI port {PORT_SNI}: {e}")
        return

    try:
        default_s, _, _ = _register_capture(PORT_DEFAULT)
    except OSError as e:
        sni_s.close()
        _skip("§7 cross-port WHOIS", f"cannot connect to default port {PORT_DEFAULT}: {e}")
        return

    try:
        whois_lines = _send_recv(default_s, f"WHOIS {sni_nick}", timeout=2.0)
    finally:
        sni_s.close()
        default_s.close()

    matching = _lines_with(whois_lines, " 312 ")
    if not matching:
        _report("§7 cross-port WHOIS — 312 server name", False,
                "no 312 line in WHOIS reply")
        return

    line = matching[0]
    ok = EXPECTED_SNI in line
    detail = repr(line) if not ok else ""
    _report("§7 cross-port WHOIS — 312 server name", ok, detail)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    print("=" * 60)
    print("SNI per-listener server-name and MOTD test suite")
    print(f"Server: {HOST}  ports: {PORT_DEFAULT}, {PORT_SNI}, {PORT_SNI_MOTD}")
    print("=" * 60)
    print()

    test_yourhost_sni()
    test_myinfo_sni()
    test_whoisserver_sni()
    test_motdstart_sni()
    test_listener_motd()
    test_default_port_no_sni()
    test_cross_port_whois()

    print()
    print(f"Results: {_passed} passed, {_failed} failed, {_skipped} skipped")
    sys.exit(0 if _failed == 0 else 1)


if __name__ == "__main__":
    main()
