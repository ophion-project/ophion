#!/usr/bin/env python3
"""
test_burst_receive.py — Test that the hub correctly receives and processes
msgpack-encoded EUID and SJOIN burst from a fake leaf server.

This tests the RECEIVE side of the transport (leaf → hub), which is what
causes "channels empty / users invisible" after linking.

Two scenarios are tested:
  A) STARTMSGPACK arrives in a separate read from the msgpack frames
     (original code path — should work if transport is correct)
  B) STARTMSGPACK + msgpack frames arrive in the same TCP read
     (our packet.c fix code path)

Hub: 127.0.0.1:16667
"""

import socket
import struct
import time
import re
import sys

HUB_HOST = "127.0.0.1"
HUB_PORT = 16667
LEAF_SID  = "9LE"
LEAF_NAME = "leaf.test"
HUB_PASS  = "hubpass"   # what hub sends to leaf (leaf's accept_password = "leafpass")
LEAF_PASS = "leafpass"  # what leaf sends to hub (hub's accept_password = "leafpass")

_passed = 0
_failed = 0

def ok(name, detail=""):
    global _passed; _passed += 1
    print(f"  [\033[32mPASS\033[0m] {name}" + (f"  ({detail})" if detail else ""))

def fail(name, detail=""):
    global _failed; _failed += 1
    print(f"  [\033[31mFAIL\033[0m] {name}" + (f"  ({detail})" if detail else ""))

def check(name, cond, detail=""):
    if cond: ok(name, detail)
    else: fail(name, detail)


# ── msgpack encode helpers ──────────────────────────────────────────────────

def _mp_str(s):
    data = s.encode()
    n = len(data)
    if n <= 31:   return bytes([0xa0 | n]) + data
    if n <= 255:  return bytes([0xd9, n]) + data
    return bytes([0xda, n >> 8, n & 0xff]) + data

def _mp_frame(origin, command, params):
    payload = bytes([0x93])                      # fixarray(3)
    payload += _mp_str(origin) if origin else bytes([0xc0])  # origin or nil
    payload += _mp_str(command)                  # command
    n = min(len(params), 15)
    payload += bytes([0x90 | n])                 # params fixarray
    for p in params[:n]:
        payload += _mp_str(str(p))
    return struct.pack('>I', len(payload)) + payload


# ── fake TS6 leaf ────────────────────────────────────────────────────────────

class FakeLeaf:
    def __init__(self, timeout=10, leaf_sid=LEAF_SID, leaf_name=LEAF_NAME):
        self._buf = b""
        self._leaf_sid  = leaf_sid
        self._leaf_name = leaf_name
        self._sock = socket.socket()
        self._sock.settimeout(timeout)
        self._sock.connect((HUB_HOST, HUB_PORT))

    def send(self, line):
        self._sock.sendall((line + "\r\n").encode())

    def send_raw(self, data: bytes):
        self._sock.sendall(data)

    def recv_lines(self, timeout=3.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            self._sock.settimeout(max(0.05, deadline - time.time()))
            try:
                chunk = self._sock.recv(8192)
                if not chunk:
                    break
                self._buf += chunk
            except (socket.timeout, OSError):
                break
            while b"\r\n" in self._buf:
                line, self._buf = self._buf.split(b"\r\n", 1)
                yield line.decode(errors="replace")

    def wait(self, pattern, timeout=5.0):
        for line in self.recv_lines(timeout):
            if re.search(pattern, line, re.IGNORECASE):
                return line
        return None

    def drain(self, timeout=1.0):
        for _ in self.recv_lines(timeout):
            pass

    def handshake(self, extra_caps="MSGPACK"):
        caps = ("QS EX CHW IE KLN KNOCK TB UNKLN CLUSTER ENCAP SERVICES "
                "RSFNC SAVE EUID EOPMOD BAN MLOCK BPROP AUTOSID HASHCHECK MSEQ IRCX "
                + extra_caps).strip()
        self.send(f"PASS {LEAF_PASS} TS 6 :{self._leaf_sid}")
        self.send(f"CAPAB :{caps}")
        self.send(f"SERVER {self._leaf_name} 1 :Test Leaf")

        hub_sid = None
        for line in self.recv_lines(8):
            if re.match(r"^PING\b", line, re.I):
                tok = line.split(":")[-1]
                self.send(f"PONG :{self._leaf_sid} :{tok}")
            if re.match(r"^PASS\b", line, re.I):
                parts = line.split()
                if len(parts) >= 5:
                    hub_sid = parts[-1].lstrip(":")
            if re.match(r"^SVINFO\b", line, re.I):
                self.send(f"SVINFO 6 6 0 :{int(time.time())}")
                break
        return hub_sid

    def close(self):
        try:
            self.send(f"SQUIT {self._leaf_name} :test done")
        except Exception:
            pass
        try:
            self._sock.close()
        except Exception:
            pass


# ── IRC client helper to verify hub state ───────────────────────────────────

class IRCClient:
    def __init__(self, nick, timeout=8):
        self.nick = nick
        self._buf = ""
        self._sock = socket.socket()
        self._sock.settimeout(timeout)
        self._sock.connect((HUB_HOST, HUB_PORT))
        self._send(f"NICK {nick}")
        self._send(f"USER {nick} 0 * :Test client")
        deadline = time.time() + 10
        for line in self._lines(deadline):
            if f" 376 {nick} " in line or f" 422 {nick} " in line:
                break
        self._drain(0.5)

    def _send(self, line):
        self._sock.sendall((line + "\r\n").encode())

    def _lines(self, deadline):
        while time.time() < deadline:
            self._sock.settimeout(max(0.05, deadline - time.time()))
            try:
                chunk = self._sock.recv(4096).decode(errors="replace")
                if not chunk: break
                self._buf += chunk
            except (socket.timeout, OSError):
                break
            while "\r\n" in self._buf:
                line, self._buf = self._buf.split("\r\n", 1)
                yield line

    def _drain(self, secs):
        for _ in self._lines(time.time() + secs): pass

    def whois(self, nick, timeout=4.0):
        self._send(f"WHOIS {nick}")
        lines = []
        for line in self._lines(time.time() + timeout):
            lines.append(line)
            if " 318 " in line or " 401 " in line:
                break
        return lines

    def names(self, channel, timeout=4.0):
        self._send(f"NAMES {channel}")
        lines = []
        for line in self._lines(time.time() + timeout):
            lines.append(line)
            if " 366 " in line:
                break
        return lines

    def close(self):
        try:
            self._send("QUIT :done")
            self._sock.close()
        except Exception:
            pass


# ── test: scenario A — STARTMSGPACK and msgpack frames in separate sends ────

def test_burst_separate_sends():
    """
    FakeLeaf sends STARTMSGPACK, then (after a pause) sends EUID+SJOIN as
    msgpack frames.  These should arrive in separate TCP reads.
    """
    print("\n[§A  Burst receive: STARTMSGPACK and frames in separate sends]")

    LEAF_SID_A  = "9LA"
    LEAF_NAME_A = "leafa.test"
    FAKE_UID  = f"{LEAF_SID_A}AAAA01"
    FAKE_NICK = "fakeuser_A"
    FAKE_CHAN  = "#testburst_A"
    ts = int(time.time())

    lf = FakeLeaf(leaf_sid=LEAF_SID_A, leaf_name=LEAF_NAME_A)
    hub_sid = lf.handshake()

    # Wait for hub to send its burst (including STARTMSGPACK to us)
    lf.drain(2.0)

    # Step 1: send STARTMSGPACK to hub (plain text)
    lf.send("STARTMSGPACK")
    time.sleep(0.5)   # force separate TCP segment/read

    # Step 2: send EUID as msgpack frame
    euid_frame = _mp_frame(LEAF_SID_A, "EUID", [
        FAKE_NICK, "1", str(ts), "+",
        "testuser", "fake.host", "0",
        FAKE_UID, "*", "*", "A fake user"
    ])
    lf.send_raw(euid_frame)
    time.sleep(0.1)

    # Step 3: send SJOIN as msgpack frame
    sjoin_frame = _mp_frame(LEAF_SID_A, "SJOIN", [
        str(ts), FAKE_CHAN, "+nt", f"@{FAKE_UID}"
    ])
    lf.send_raw(sjoin_frame)
    time.sleep(0.1)

    # Step 4: send PONG to hub's end-of-burst PING so the hub marks us as EoB
    pong_frame = _mp_frame(LEAF_SID_A, "PONG", [LEAF_SID_A, hub_sid])
    lf.send_raw(pong_frame)
    time.sleep(1.0)   # give hub time to process

    # Verify via a regular IRC client
    cli = IRCClient("verifyA")
    whois_lines = cli.whois(FAKE_NICK)
    names_lines  = cli.names(FAKE_CHAN)

    user_found = any(FAKE_NICK.lower() in l.lower() and " 311 " in l for l in whois_lines)
    chan_found  = any(FAKE_NICK.lower() in l.lower() for l in names_lines)

    check("§A EUID processed — user visible via WHOIS", user_found,
          f"whois={[l for l in whois_lines if '311' in l or FAKE_NICK in l]}")
    check("§A SJOIN processed — user in channel via NAMES", chan_found,
          f"names={[l for l in names_lines if FAKE_CHAN in l or FAKE_NICK in l]}")

    cli.close()
    lf.close()


# ── test: scenario B — STARTMSGPACK and msgpack frames in ONE send ──────────

def test_burst_combined_send():
    """
    FakeLeaf sends STARTMSGPACK and all msgpack frames in a single socket write
    so they arrive in the same TCP read on the hub.  This is the scenario our
    packet.c fix addresses.
    """
    print("\n[§B  Burst receive: STARTMSGPACK + frames in one combined send]")

    LEAF_SID_B  = "9LB"
    LEAF_NAME_B = "leafb.test"
    FAKE_UID  = f"{LEAF_SID_B}BBBB02"
    FAKE_NICK = "fakeuser_B"
    FAKE_CHAN  = "#testburst_B"
    ts = int(time.time())

    lf = FakeLeaf(leaf_sid=LEAF_SID_B, leaf_name=LEAF_NAME_B)
    hub_sid = lf.handshake()
    lf.drain(2.0)

    # Build STARTMSGPACK\r\n + EUID frame + SJOIN frame + PING frame
    # all as a single byte string so they go out in ONE send
    combined  = b"STARTMSGPACK\r\n"
    combined += _mp_frame(LEAF_SID_B, "EUID", [
        FAKE_NICK, "1", str(ts), "+",
        "testuser", "fake.host", "0",
        FAKE_UID, "*", "*", "B fake user"
    ])
    combined += _mp_frame(LEAF_SID_B, "SJOIN", [
        str(ts), FAKE_CHAN, "+nt", f"@{FAKE_UID}"
    ])
    combined += _mp_frame(LEAF_SID_B, "PONG", [LEAF_SID_B, hub_sid])

    lf.send_raw(combined)
    time.sleep(1.0)

    cli = IRCClient("verifyB")
    whois_lines = cli.whois(FAKE_NICK)
    names_lines  = cli.names(FAKE_CHAN)

    user_found = any(FAKE_NICK.lower() in l.lower() and " 311 " in l for l in whois_lines)
    chan_found  = any(FAKE_NICK.lower() in l.lower() for l in names_lines)

    check("§B EUID processed — user visible via WHOIS", user_found,
          f"whois={[l for l in whois_lines if '311' in l or FAKE_NICK in l]}")
    check("§B SJOIN processed — user in channel via NAMES", chan_found,
          f"names={[l for l in names_lines if FAKE_CHAN in l or FAKE_NICK in l]}")

    cli.close()
    lf.close()


# ── test: scenario C — plain burst (no msgpack) ─────────────────────────────

def test_burst_plain():
    """
    FakeLeaf sends EUID+SJOIN as plain IRC text (no MSGPACK).
    This should always work and serves as a baseline.
    """
    print("\n[§C  Burst receive: plain text EUID+SJOIN (baseline)]")

    FAKE_UID  = f"{LEAF_SID}CCCC03"
    FAKE_NICK = "fakeuser_C"
    FAKE_CHAN  = "#testburst_C"
    ts = int(time.time())

    # Connect without MSGPACK cap so hub won't send STARTMSGPACK
    lf = FakeLeaf()
    hub_sid = lf.handshake(extra_caps="")   # no MSGPACK
    lf.drain(2.0)

    # Send plain EUID + SJOIN
    lf.send(f":{LEAF_SID} EUID {FAKE_NICK} 1 {ts} + testuser fake.host 0 {FAKE_UID} * * :C fake user")
    lf.send(f":{LEAF_SID} SJOIN {ts} {FAKE_CHAN} +nt :@{FAKE_UID}")
    lf.send(f":{LEAF_SID} PING {LEAF_SID}")
    time.sleep(1.0)

    cli = IRCClient("verifyC")
    whois_lines = cli.whois(FAKE_NICK)
    names_lines  = cli.names(FAKE_CHAN)

    user_found = any(FAKE_NICK.lower() in l.lower() and " 311 " in l for l in whois_lines)
    chan_found  = any(FAKE_NICK.lower() in l.lower() for l in names_lines)

    check("§C EUID processed — user visible via WHOIS", user_found,
          f"whois={[l for l in whois_lines if '311' in l or FAKE_NICK in l]}")
    check("§C SJOIN processed — user in channel via NAMES", chan_found,
          f"names={[l for l in names_lines if FAKE_CHAN in l or FAKE_NICK in l]}")

    cli.close()
    lf.close()


# ── main ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("Ophion S2S Burst Receive Test")
    print("=" * 60)

    for fn in [test_burst_plain, test_burst_separate_sends, test_burst_combined_send]:
        try:
            fn()
        except Exception as exc:
            fail(fn.__name__, str(exc))
            import traceback; traceback.print_exc()
        time.sleep(2.0)  # allow hub to deregister the leaf before next test

    print()
    print("=" * 60)
    total = _passed + _failed
    print(f"Results: {_passed}/{total} passed, {_failed} failed")
    sys.exit(1 if _failed else 0)
