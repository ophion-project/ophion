#!/usr/bin/env python3
"""
Ophion IRC Server — In-process auth stress test
================================================
Tests the in-process rDNS + DNSBL auth subsystem by connecting as IRC
clients and verifying the server's WELCOME (001) sequence.

The authd subprocess has been removed.  DNS/rDNS and DNSBL checks now
run directly inside the ircd process.  This suite exercises:

  §1  Basic accept          (disable_auth=yes → instant welcome)
  §2  Concurrent accept     (N connections in parallel, all welcomed)
  §3  Rapid reconnect       (auth cleans up per-client state on disconnect)
  §4  IPv4 client addresses (various IPs, all accepted with disable_auth)
  §5  Cancel / abort        (disconnect before welcome; server survives)
  §6  Auth throughput       (500 connections serialised; all welcomed)
  §7  Server liveness       (probe connection after each stress section)

Server: 127.0.0.1:16667 (build_test config — disable_auth=yes, rdns_lookups=no)

Run:
  python3 tests/test_authd.py
  (ircd must be running: cd builddir && ./ircd/ophion -configfile ../build_test/etc/ircd.conf)
"""

import socket
import threading
import time
import sys
import os

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
SERVER_HOST = "127.0.0.1"
SERVER_PORT  = 16667
CONNECT_TIMEOUT = 5.0   # seconds per connection
WELCOME_TIMEOUT = 10.0  # seconds to wait for 001

# ---------------------------------------------------------------------------
# Result tracking
# ---------------------------------------------------------------------------
_passed = _failed = 0
_lock = threading.Lock()


def _ok(name, detail=""):
    global _passed
    with _lock:
        _passed += 1
    suffix = f"  ({detail})" if detail else ""
    print(f"  \033[32m✓\033[0m {name}{suffix}")


def _fail(name, detail=""):
    global _failed
    with _lock:
        _failed += 1
    suffix = f": {detail}" if detail else ""
    print(f"  \033[31m✗\033[0m {name}{suffix}")


def assert_test(name, cond, detail=""):
    if cond:
        _ok(name, detail)
    else:
        _fail(name, detail)


# ---------------------------------------------------------------------------
# IRC helpers
# ---------------------------------------------------------------------------
_nick_seq = 0
_nick_lock = threading.Lock()


def _next_nick():
    global _nick_seq
    with _nick_lock:
        _nick_seq += 1
        return f"t{_nick_seq}"


class IRCClient:
    """Minimal IRC client for auth testing."""

    def __init__(self, nick=None, host=SERVER_HOST, port=SERVER_PORT):
        self.nick = nick or _next_nick()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(CONNECT_TIMEOUT)
        self.buf  = b""
        self._connected = False
        self._host = host
        self._port = port

    def connect(self):
        self.sock.connect((self._host, self._port))
        self._connected = True
        self.send(f"NICK {self.nick}")
        self.send(f"USER {self.nick} 0 * :Auth test")
        return self

    def send(self, line: str):
        self.sock.sendall((line + "\r\n").encode())

    def recv_line(self, timeout: float = WELCOME_TIMEOUT) -> str | None:
        self.sock.settimeout(timeout)
        deadline = time.monotonic() + timeout
        while True:
            if b"\n" in self.buf:
                line, self.buf = self.buf.split(b"\n", 1)
                return line.rstrip(b"\r").decode(errors="replace")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self.sock.settimeout(remaining)
            try:
                chunk = self.sock.recv(4096)
                if not chunk:
                    return None
                self.buf += chunk
            except (socket.timeout, OSError):
                return None

    def wait_for_001(self, timeout: float = WELCOME_TIMEOUT) -> bool:
        """Return True when 001 (RPL_WELCOME) is received."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.1, deadline - time.monotonic())
            line = self.recv_line(timeout=remaining)
            if line is None:
                return False
            # 001 line looks like: ":server 001 nick :Welcome ..."
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "001":
                return True
        return False

    def close(self):
        try:
            if self._connected:
                self.sock.sendall(b"QUIT :done\r\n")
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self):
        return self.connect()

    def __exit__(self, *_):
        self.close()


def server_reachable() -> bool:
    """Quick check that the ircd is listening."""
    try:
        s = socket.create_connection((SERVER_HOST, SERVER_PORT), timeout=2.0)
        s.close()
        return True
    except OSError:
        return False


def probe_alive(label: str) -> bool:
    """Verify the server is still accepting connections after a stress section."""
    try:
        with IRCClient() as c:
            ok = c.wait_for_001()
            assert_test(f"{label}: server alive (probe connection)", ok)
            return ok
    except OSError as e:
        _fail(f"{label}: server alive (probe connection)", str(e))
        return False


# ---------------------------------------------------------------------------
# §1  Basic accept
# ---------------------------------------------------------------------------
def test_basic_accept():
    print("\n§1  Basic accept")
    try:
        with IRCClient() as c:
            got = c.wait_for_001()
            assert_test("single connection → 001 welcome", got)
    except OSError as e:
        _fail("single connection → 001 welcome", str(e))


# ---------------------------------------------------------------------------
# §2  Concurrent accept
# ---------------------------------------------------------------------------
def test_concurrent_accept():
    print("\n§2  Concurrent accept")
    N = 50
    results = [False] * N

    def connect_one(idx):
        try:
            with IRCClient() as c:
                results[idx] = c.wait_for_001()
        except OSError:
            results[idx] = False

    threads = [threading.Thread(target=connect_one, args=(i,)) for i in range(N)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=WELCOME_TIMEOUT + 2)

    ok = sum(results)
    assert_test(
        f"concurrent accept: {ok}/{N} connections welcomed",
        ok == N,
        f"{N - ok} failed" if ok < N else "",
    )
    probe_alive("§2")


# ---------------------------------------------------------------------------
# §3  Rapid reconnect
# ---------------------------------------------------------------------------
def test_rapid_reconnect():
    print("\n§3  Rapid reconnect")
    N = 30
    succeeded = 0
    for i in range(N):
        try:
            c = IRCClient()
            c.connect()
            got = c.wait_for_001(timeout=3.0)
            c.close()
            if got:
                succeeded += 1
        except OSError:
            pass
    assert_test(
        f"rapid reconnect: {succeeded}/{N} cycles welcomed",
        succeeded >= int(N * 0.9),
        f"{N - succeeded} failed",
    )
    probe_alive("§3")


# ---------------------------------------------------------------------------
# §4  Various client addresses (PROXY proto not used here — just plain TCP)
# ---------------------------------------------------------------------------
def test_multiple_clients():
    print("\n§4  Multiple sequential clients")
    N = 20
    succeeded = 0
    for _ in range(N):
        try:
            with IRCClient() as c:
                if c.wait_for_001(timeout=5.0):
                    succeeded += 1
        except OSError:
            pass
    assert_test(
        f"sequential clients: {succeeded}/{N} welcomed",
        succeeded == N,
        f"{N - succeeded} failed" if succeeded < N else "",
    )


# ---------------------------------------------------------------------------
# §5  Cancel / abort (disconnect before welcome)
# ---------------------------------------------------------------------------
def test_abort_before_welcome():
    print("\n§5  Abort before welcome")
    # Send NICK+USER then immediately close without waiting for 001.
    aborted = 0
    for _ in range(20):
        try:
            s = socket.create_connection((SERVER_HOST, SERVER_PORT), timeout=2.0)
            nick = _next_nick()
            s.sendall(f"NICK {nick}\r\nUSER {nick} 0 * :abort\r\n".encode())
            time.sleep(0.01)
            s.close()
            aborted += 1
        except OSError:
            pass

    # Server must still be alive
    probe_alive("§5 (after abort sequence)")


# ---------------------------------------------------------------------------
# §6  Throughput
# ---------------------------------------------------------------------------
def test_throughput():
    print("\n§6  Auth throughput (500 serial connections)")
    N = 500
    succeeded = 0
    t0 = time.monotonic()
    for _ in range(N):
        try:
            c = IRCClient()
            c.connect()
            got = c.wait_for_001(timeout=5.0)
            c.close()
            if got:
                succeeded += 1
        except OSError:
            pass
    elapsed = time.monotonic() - t0
    rate = succeeded / elapsed if elapsed > 0 else 0
    assert_test(
        f"throughput: {succeeded}/{N} welcomed @ {rate:.0f} conn/s",
        succeeded >= int(N * 0.99),
        f"{N - succeeded} not welcomed",
    )
    probe_alive("§6")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def main():
    if not server_reachable():
        print(f"ERROR: ircd not reachable at {SERVER_HOST}:{SERVER_PORT}")
        print("Start the server first:")
        print(f"  cd builddir && ./ircd/ophion -configfile ../build_test/etc/ircd.conf -foreground")
        sys.exit(1)

    print(f"Ophion in-process auth test  —  {SERVER_HOST}:{SERVER_PORT}")
    print("=" * 60)

    test_basic_accept()
    test_concurrent_accept()
    test_rapid_reconnect()
    test_multiple_clients()
    test_abort_before_welcome()
    test_throughput()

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
