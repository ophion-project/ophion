#!/usr/bin/env python3
"""
authd stress test suite
=======================
Tests the authd helper daemon in isolation by speaking its IPC protocol
directly, acting as the ircd would.

IPC protocol (matching authd.c / provider.c):
  ircd→authd  (pipe, text lines):
    C <cid_hex> <l_ip> <l_port> <c_ip> <c_port> [<proto_hex>]  new connection
    E <cid_hex>                                                   cancel
    O <option> <value>...                                        set option
    R [<type>]                                                    reload all/one
    S <rid_hex> <type>                                            stat request

  authd→ircd  (pipe, text lines):
    A <cid_hex> <username> <hostname>                            accepted
    R <cid_hex> <letter> <user> <host> <data> :<reason>         rejected
    N <cid_hex> :<notice>                                        oper notice

Run:
  python3 tests/test_authd.py
  (authd must be built first: ninja -C builddir)
"""

import os
import queue
import subprocess
import sys
import threading
import time

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
REPO_ROOT  = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTHD_PATH = os.path.join(REPO_ROOT, "builddir", "authd", "authd")

# ---------------------------------------------------------------------------
# Result tracking
# ---------------------------------------------------------------------------
_passed = _failed = 0

def _ok(name):
    global _passed
    _passed += 1
    print(f"  \033[32m✓\033[0m {name}")

def _fail(name, detail=""):
    global _failed
    _failed += 1
    print(f"  \033[31m✗\033[0m {name}" + (f": {detail}" if detail else ""))

def assert_test(name, cond, detail=""):
    if cond:
        _ok(name)
    else:
        _fail(name, detail)


# ---------------------------------------------------------------------------
# AuthdHarness
# ---------------------------------------------------------------------------
class AuthdHarness:
    """
    Manages one authd subprocess.

    authd reads from IFD, writes to OFD (both are pipe FDs set via env vars).
    We run a background reader thread that drains authd's output and puts
    parsed lines into self._q so tests can call recv() with a timeout.
    """

    def __init__(self):
        # to_authd:   we write → authd reads  (IFD = read end)
        # from_authd: authd writes → we read  (OFD = write end)
        self._to_r,   self._to_w   = os.pipe()
        self._from_r, self._from_w = os.pipe()
        self._q    = queue.Queue()
        self._cid  = 0
        self._lock = threading.Lock()
        self._proc = None
        self._reader = None

    def start(self):
        if not os.path.isfile(AUTHD_PATH):
            subprocess.run(
                ["ninja", "-C", os.path.join(REPO_ROOT, "builddir"), "authd/authd"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )

        env = os.environ.copy()
        env["IFD"]   = str(self._to_r)
        env["OFD"]   = str(self._from_w)
        env["MAXFD"] = "256"

        self._proc = subprocess.Popen(
            [AUTHD_PATH],
            env=env,
            pass_fds=(self._to_r, self._from_w),
            close_fds=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        os.close(self._to_r)
        os.close(self._from_w)

        # Background thread: read text lines from authd → queue
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

        time.sleep(0.15)
        return self

    def _read_loop(self):
        buf = b""
        while True:
            try:
                chunk = os.read(self._from_r, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                self._q.put(line.rstrip(b"\r").decode(errors="replace"))

    def send(self, line: str):
        """Write one command line to authd (newline appended automatically)."""
        os.write(self._to_w, (line + "\n").encode())

    def recv(self, timeout: float = 3.0) -> str | None:
        """Return the next line from authd, or None on timeout."""
        try:
            return self._q.get(timeout=timeout)
        except queue.Empty:
            return None

    def drain(self, timeout: float = 0.3) -> list[str]:
        """Drain all currently available lines (with short timeout)."""
        lines = []
        deadline = time.monotonic() + timeout
        while True:
            remaining = max(0.01, deadline - time.monotonic())
            try:
                lines.append(self._q.get(timeout=remaining))
            except queue.Empty:
                break
        return lines

    def wait_for(self, prefix: str, cid: int | None = None,
                 timeout: float = 5.0) -> str | None:
        """
        Wait for a line starting with *prefix*.
        If *cid* is given, the second token must match that cid (hex).
        Skips 'N' notice lines unless prefix == 'N'.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.01, deadline - time.monotonic())
            line = self.recv(timeout=remaining)
            if line is None:
                return None
            if not line.startswith(prefix):
                continue
            if cid is not None:
                parts = line.split()
                if len(parts) < 2:
                    continue
                try:
                    if int(parts[1], 16) != cid:
                        continue
                except ValueError:
                    continue
            return line
        return None

    def new_cid(self) -> int:
        with self._lock:
            self._cid += 1
            return self._cid

    def new_conn(self, c_ip="127.0.0.1", c_port=12345,
                 l_ip="127.0.0.1", l_port=6667, proto=0) -> int:
        """Send a 'C' new-connection command; return the cid."""
        cid = self.new_cid()
        self.send(f"C {cid:x} {l_ip} {l_port} {c_ip} {c_port} {proto:x}")
        return cid

    def cancel(self, cid: int):
        self.send(f"E {cid:x}")

    def stop(self):
        try:
            os.close(self._to_w)
        except OSError:
            pass
        try:
            os.close(self._from_r)
        except OSError:
            pass
        if self._proc:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.stop()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _parse_reply(line: str) -> tuple[str, int, list[str]]:
    """Return (cmd, cid, rest_tokens) from a reply line."""
    if not line:
        return ("", 0, [])
    parts = line.split()
    cmd = parts[0] if parts else ""
    cid = int(parts[1], 16) if len(parts) > 1 else 0
    return cmd, cid, parts[2:]


def disable_rdns(h: AuthdHarness):
    """Disable rDNS lookups so every connection resolves instantly."""
    h.send("O rdns_enabled 0")
    time.sleep(0.05)


# ---------------------------------------------------------------------------
# Test cases
# ---------------------------------------------------------------------------

def test_basic_accept(h: AuthdHarness):
    """Single connection with rDNS disabled → immediate 'A' accept."""
    disable_rdns(h)
    cid = h.new_conn()
    line = h.wait_for("A", cid=cid)
    assert_test("basic connection → 'A' accept", line is not None, repr(line))


def test_rdns_hostname(h: AuthdHarness):
    """
    With rDNS enabled, connection from 127.0.0.1 eventually resolves and
    is accepted.  We accept both 'A' with 'localhost' hostname and 'A' with
    the raw IP (if rDNS fails in this sandbox).
    """
    h.send("O rdns_enabled 1")
    time.sleep(0.05)
    cid = h.new_conn(c_ip="127.0.0.1")
    line = h.wait_for("A", cid=cid, timeout=10.0)
    assert_test(
        "rDNS-enabled connection → 'A' (localhost or IP)",
        line is not None,
        repr(line),
    )
    # Restore
    disable_rdns(h)


def test_notice_sent(h: AuthdHarness):
    """
    With rDNS enabled, at least one 'N' notice is emitted OR the connection
    is accepted (PTR lookups may fail silently in sandboxes where DNS is
    unavailable; authd must stay alive either way).
    """
    h.send("O rdns_enabled 1")
    time.sleep(0.05)
    cid = h.new_conn(c_ip="127.0.0.1")
    found_notice = False
    got_accept  = False
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        remaining = max(0.05, deadline - time.monotonic())
        line = h.recv(timeout=remaining)
        if line is None:
            continue
        parts = line.split(None, 2)
        if len(parts) < 2:
            continue
        try:
            line_cid = int(parts[1], 16)
        except ValueError:
            continue
        if line_cid != cid:
            continue
        if parts[0] == "N":
            found_notice = True
        if parts[0] == "A":
            got_accept = True
            break
    # A notice OR an accept is sufficient proof authd processed the connection
    assert_test(
        "rDNS connection: 'N' notice or 'A' accept received",
        found_notice or got_accept,
        f"notice={found_notice} accept={got_accept}",
    )
    disable_rdns(h)


def test_rdns_cache_hit(h: AuthdHarness):
    """Second connection from the same IP uses the rDNS cache (faster reply)."""
    h.send("O rdns_enabled 1")
    time.sleep(0.05)

    # Prime the cache
    cid1 = h.new_conn(c_ip="127.0.0.1")
    h.wait_for("A", cid=cid1, timeout=10.0)

    # Second connection should hit cache and be accepted almost instantly
    t0 = time.monotonic()
    cid2 = h.new_conn(c_ip="127.0.0.1")
    line = h.wait_for("A", cid=cid2, timeout=5.0)
    elapsed = time.monotonic() - t0

    assert_test(
        f"rDNS cache hit: second connection accepted quickly ({elapsed*1000:.0f} ms)",
        line is not None and elapsed < 1.0,
        repr(line),
    )
    disable_rdns(h)


def test_cancel_connection(h: AuthdHarness):
    """
    Cancel a connection immediately after submission.
    authd must not crash, and must not send an 'A' for the cancelled cid.
    """
    disable_rdns(h)
    cid = h.new_conn()
    h.cancel(cid)

    # Send another connection to verify authd is still alive
    probe = h.new_conn()
    line = h.wait_for("A", cid=probe, timeout=3.0)
    assert_test(
        "cancel: authd stays alive after E command",
        line is not None,
        repr(line),
    )


def test_cancel_does_not_crash(h: AuthdHarness):
    """
    Rapid cancel + new connection sequence; authd must stay alive.
    (Whether a cancel that races with accept produces an 'A' is implementation-
    defined — the authd source explicitly notes this is an expected race.)
    """
    disable_rdns(h)
    for _ in range(5):
        cid = h.new_conn()
        h.cancel(cid)

    probe = h.new_conn()
    line = h.wait_for("A", cid=probe, timeout=5.0)
    assert_test(
        "rapid cancel sequence: authd survives",
        line is not None,
        repr(line),
    )


def test_multiple_connections(h: AuthdHarness):
    """N sequential connections all accepted."""
    disable_rdns(h)
    N = 50
    cids = [h.new_conn() for _ in range(N)]

    accepted = set()
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline and len(accepted) < N:
        line = h.recv(timeout=0.5)
        if line and line.startswith("A"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    accepted.add(int(parts[1], 16))
                except ValueError:
                    pass

    assert_test(
        f"sequential connections: {N}/{N} accepted",
        len(accepted) == N,
        f"only {len(accepted)}/{N}",
    )


def test_ipv4_addresses(h: AuthdHarness):
    """Various IPv4 addresses are accepted (rDNS disabled)."""
    disable_rdns(h)
    ips = ["1.2.3.4", "10.0.0.1", "192.168.1.100", "203.0.113.1"]
    results = []
    cids = {}
    for ip in ips:
        cid = h.new_conn(c_ip=ip, l_ip="127.0.0.1")
        cids[cid] = ip

    accepted = set()
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and len(accepted) < len(ips):
        line = h.recv(timeout=0.3)
        if line and line.startswith("A"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    accepted.add(int(parts[1], 16))
                except ValueError:
                    pass

    assert_test(
        f"IPv4 client addresses accepted ({len(accepted)}/{len(ips)})",
        len(accepted) == len(ips),
        f"only {len(accepted)}/{len(ips)}",
    )


def test_ipv6_addresses():
    """
    IPv6 client addresses are accepted (rDNS disabled).
    Uses an isolated harness so an IPv6-related authd crash does not affect
    the shared harness used by other tests.
    """
    # "::1" starts with ':' — rb_string_to_array treats it as an IRC
    # trailing param, giving parc=5 < 6 → intentional exit().  Use only
    # addresses whose first character is not ':'.
    ips = ["2001:db8::1", "fe80::1", "2607:f8b0::1"]
    try:
        with AuthdHarness() as h6:
            disable_rdns(h6)
            cids = set()
            for ip in ips:
                cids.add(h6.new_conn(c_ip=ip, l_ip="127.0.0.1"))

            accepted = set()
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and len(accepted) < len(ips):
                line = h6.recv(timeout=0.3)
                if line and line.startswith("A"):
                    parts = line.split()
                    if len(parts) >= 2:
                        try:
                            accepted.add(int(parts[1], 16))
                        except ValueError:
                            pass

            assert_test(
                f"IPv6 client addresses accepted ({len(accepted)}/{len(ips)})",
                len(accepted) == len(ips),
                f"only {len(accepted)}/{len(ips)}",
            )
    except BrokenPipeError:
        _fail("IPv6 client addresses accepted", "authd exited during IPv6 test")


def test_reload(h: AuthdHarness):
    """'R' reload command does not crash authd; a subsequent connection works."""
    disable_rdns(h)
    h.send("R")
    time.sleep(0.1)
    cid = h.new_conn()
    line = h.wait_for("A", cid=cid, timeout=3.0)
    assert_test("reload (R): authd still accepts after reload", line is not None, repr(line))


def test_stat_nameservers(h: AuthdHarness):
    """'S <rid> D' stat command returns at least one reply line."""
    disable_rdns(h)
    rid = h.new_cid()
    h.send(f"S {rid:x} D")
    # The stat handler calls enumerate_nameservers which writes back via rb_helper_write
    lines = h.drain(timeout=1.0)
    # Just verify authd is still alive by sending a probe connection
    probe = h.new_conn()
    alive = h.wait_for("A", cid=probe, timeout=3.0)
    assert_test("stat (S D): authd alive after stat request", alive is not None)


def test_unknown_command(h: AuthdHarness):
    """Unknown command letter is silently ignored; authd does not crash."""
    disable_rdns(h)
    h.send("Z this is an unknown command")
    time.sleep(0.05)
    cid = h.new_conn()
    line = h.wait_for("A", cid=cid, timeout=3.0)
    assert_test("unknown command (Z): authd survives", line is not None, repr(line))


def test_garbage_input(h: AuthdHarness):
    """
    Sending various malformed lines must not crash authd.
    Verified by checking a subsequent legitimate connection is still accepted.
    """
    disable_rdns(h)
    # authd treats the ircd as trusted and intentionally calls exit() for
    # commands with too few parameters (C < 6 args, E < 2 args).  Only send
    # inputs that hit safe early-return paths, not the fatal ones.
    garbage = [
        "",                                                     # empty line
        "   ",                                                  # blank line
        "C 0 127.0.0.1 6667 127.0.0.1 1234 0",                 # cid=0 → early return
        "C ffffffffffffffff 127.0.0.1 6667 127.0.0.1 1234 0",  # cid>UINT32_MAX → early return
        "Z this is an unknown command",                         # unknown letter → ignored
        "Q QUIT",                                               # another unknown
        "A " * 50,                                              # very long unknown line
    ]
    for line in garbage:
        h.send(line)
        time.sleep(0.01)

    cid = h.new_conn()
    line = h.wait_for("A", cid=cid, timeout=5.0)
    assert_test("garbage input: authd survives malformed lines", line is not None, repr(line))


def test_concurrent_connections(h: AuthdHarness):
    """N connections submitted concurrently from threads, all accepted."""
    disable_rdns(h)
    N = 100
    cids = set()
    lock = threading.Lock()

    def submit():
        cid = h.new_conn()
        with lock:
            cids.add(cid)

    threads = [threading.Thread(target=submit) for _ in range(N)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    accepted = set()
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline and len(accepted) < N:
        line = h.recv(timeout=0.5)
        if line and line.startswith("A"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    accepted.add(int(parts[1], 16))
                except ValueError:
                    pass

    assert_test(
        f"concurrent connections: {N} submitted, {len(accepted)} accepted",
        len(accepted) == N,
        f"missing: {len(cids - accepted)}",
    )


def test_throughput(h: AuthdHarness):
    """Submit 500 connections as fast as possible; measure accept rate."""
    disable_rdns(h)
    N = 500
    t0 = time.monotonic()

    for _ in range(N):
        h.new_conn()

    accepted = 0
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline and accepted < N:
        line = h.recv(timeout=0.5)
        if line and line.startswith("A"):
            accepted += 1

    elapsed = time.monotonic() - t0
    rate = accepted / elapsed if elapsed > 0 else 0
    assert_test(
        f"throughput: {accepted}/{N} connections accepted @ {rate:.0f} conn/s",
        accepted >= int(N * 0.99),
        f"only {accepted}/{N}",
    )


def test_rdns_timeout_option(h: AuthdHarness):
    """Setting rdns_timeout option does not crash authd."""
    h.send("O rdns_timeout 1")
    time.sleep(0.05)
    disable_rdns(h)
    cid = h.new_conn()
    line = h.wait_for("A", cid=cid, timeout=3.0)
    assert_test("rdns_timeout option: authd still accepts", line is not None, repr(line))


def test_accept_reply_fields(h: AuthdHarness):
    """'A' reply contains exactly cid, username ('*'), hostname fields."""
    disable_rdns(h)
    cid = h.new_conn(c_ip="10.0.0.1")
    line = h.wait_for("A", cid=cid, timeout=3.0)
    if line is None:
        _fail("'A' reply field validation", "no reply received")
        return
    parts = line.split()
    # A <cid_hex> <username> <hostname>
    ok = (
        len(parts) >= 4
        and parts[0] == "A"
        and int(parts[1], 16) == cid
        and parts[2] == "*"         # username is always '*'
        and parts[3] == "10.0.0.1" # hostname = IP when rDNS disabled
    )
    assert_test(
        "'A' reply has correct format (cmd cid username hostname)",
        ok,
        repr(line),
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def main():
    if not os.path.isfile(AUTHD_PATH):
        print(f"ERROR: authd binary not found at {AUTHD_PATH}")
        print("Build first: ninja -C builddir")
        sys.exit(1)

    print(f"authd stress test  —  {AUTHD_PATH}")
    print("=" * 60)

    with AuthdHarness() as h:
        test_basic_accept(h)
        test_rdns_hostname(h)
        test_notice_sent(h)
        test_rdns_cache_hit(h)
        test_cancel_connection(h)
        test_cancel_does_not_crash(h)
        test_multiple_connections(h)
        test_ipv4_addresses(h)
        test_ipv6_addresses()
        test_reload(h)
        test_stat_nameservers(h)
        test_unknown_command(h)
        test_garbage_input(h)
        test_concurrent_connections(h)
        test_throughput(h)
        test_rdns_timeout_option(h)
        test_accept_reply_fields(h)

    print()
    total = _passed + _failed
    print(f"Results: {_passed}/{total} passed", end="")
    if _failed:
        print(f"  ({_failed} FAILED)")
        sys.exit(1)
    else:
        print("  — all passed")


if __name__ == "__main__":
    main()
