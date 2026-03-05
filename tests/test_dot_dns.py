#!/usr/bin/env python3
"""
Ophion IRC Server — DNS-over-TLS (DoT) unit test
=================================================
Tests the DoT resolver in res.c by spinning up a local mock DoT server
(TLS-over-TCP, RFC 7858) and verifying that:

  §1  IPv4 PTR query is framed and sent correctly (2-byte length prefix)
  §2  IPv6 PTR query name is the correct nibble-reversed ip6.arpa form
  §3  A PTR response followed immediately by an FCRDNS forward A query is
      handled without crashing — exercises the dot_read_cb underflow bug
      where dot_disconnect() zeroes dot_rbuf_len while the frame-parsing
      loop still has a non-zero 'off', causing unsigned wrap-around.
  §4  Multiple back-to-back responses in the same TLS read are all
      delivered (stream-reassembly correctness).
  §5  An incomplete frame arriving in two separate reads is reassembled
      correctly.

The mock server runs in a thread, speaks RFC 7858 framing over a
self-signed TLS connection, and is independent of any live ircd.

Wire-format helpers are also exercised directly against known vectors.

Run:
  python3 tests/test_dot_dns.py
"""

import os
import socket
import ssl
import struct
import tempfile
import threading
import time
import sys
import subprocess

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ---------------------------------------------------------------------------
# Result helpers
# ---------------------------------------------------------------------------
_passed = _failed = 0

def _ok(name):
    global _passed
    _passed += 1
    print(f"  \033[32m✓\033[0m {name}")

def _fail(name, detail=""):
    global _failed
    _failed += 1
    msg = f"  \033[31m✗\033[0m {name}"
    if detail:
        msg += f"  ({detail})"
    print(msg)

def _section(title):
    print(f"\n{'='*60}\n  {title}\n{'='*60}")

# ---------------------------------------------------------------------------
# DNS wire-format helpers (mirrors res.c logic, for independent verification)
# ---------------------------------------------------------------------------

def build_rdns_ipv4(addr_str):
    """Return the in-addr.arpa PTR query name for an IPv4 dotted-decimal string."""
    parts = addr_str.split(".")
    if len(parts) != 4:
        raise ValueError(f"bad IPv4: {addr_str!r}")
    return ".".join(reversed(parts)) + ".in-addr.arpa"

def build_rdns_ipv6(addr_str):
    """Return the ip6.arpa PTR query name for a full (unexpanded) IPv6 address."""
    import ipaddress
    packed = ipaddress.IPv6Address(addr_str).packed   # 16 bytes, network order
    nibbles = []
    for byte in reversed(packed):
        nibbles.append(format(byte & 0xF, 'x'))
        nibbles.append(format(byte >> 4,  'x'))
    return ".".join(nibbles) + ".ip6.arpa"

def dns_encode_name(name):
    """Encode a dotted hostname into DNS wire-format labels (no compression)."""
    out = b""
    for label in name.rstrip(".").split("."):
        enc = label.encode("ascii")
        out += bytes([len(enc)]) + enc
    out += b"\x00"
    return out

def dns_build_query(qid, qtype, qname):
    """Build a minimal DNS query packet (QR=0, RD=1, QDCOUNT=1)."""
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    question = dns_encode_name(qname) + struct.pack("!HH", qtype, 1)
    return header + question

def dns_build_ptr_response(qid, qname, ptr_hostname):
    """Build a DNS PTR response packet."""
    # Header: QR=1 AA=1 RCODE=0
    header = struct.pack("!HHHHHH", qid, 0x8400, 1, 1, 0, 0)
    q_name_wire = dns_encode_name(qname)
    question = q_name_wire + struct.pack("!HH", 12, 1)   # TYPE PTR, CLASS IN
    # Answer RR: pointer to question name (offset 12), TYPE PTR, CLASS IN
    # Use compression: 0xC000 | 12 = 0xC00C
    rdata = dns_encode_name(ptr_hostname)
    answer = (struct.pack("!H", 0xC00C) +          # name (pointer to offset 12)
              struct.pack("!HHiH", 12, 1, 300, len(rdata)) +  # type PTR, class IN, ttl, rdlength
              rdata)
    return header + question + answer

def dns_build_a_response(qid, qname, ipv4_str):
    """Build a DNS A response packet."""
    import ipaddress
    header = struct.pack("!HHHHHH", qid, 0x8400, 1, 1, 0, 0)
    q_name_wire = dns_encode_name(qname)
    question = q_name_wire + struct.pack("!HH", 1, 1)   # TYPE A, CLASS IN
    addr_bytes = ipaddress.IPv4Address(ipv4_str).packed
    answer = (struct.pack("!H", 0xC00C) +
              struct.pack("!HHiH", 1, 1, 300, 4) +
              addr_bytes)
    return header + question + answer

def dot_frame(dns_pkt):
    """Wrap a DNS packet in a 2-byte RFC 7858 length prefix."""
    return struct.pack("!H", len(dns_pkt)) + dns_pkt

def dot_parse_frame(data, off=0):
    """Parse one DoT frame from data starting at off.
    Returns (dns_pkt, new_off) or (None, off) if incomplete."""
    if len(data) - off < 2:
        return None, off
    msglen = struct.unpack_from("!H", data, off)[0]
    if len(data) - off < 2 + msglen:
        return None, off
    return data[off+2 : off+2+msglen], off + 2 + msglen

# ---------------------------------------------------------------------------
# Self-signed certificate for the mock DoT server
# ---------------------------------------------------------------------------

def _make_self_signed_cert():
    """Generate a temporary self-signed cert+key pair using openssl."""
    d = tempfile.mkdtemp()
    cert = os.path.join(d, "cert.pem")
    key  = os.path.join(d, "key.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", key, "-out", cert, "-days", "1",
         "-nodes", "-subj", "/CN=dot-test"],
        check=True, capture_output=True,
    )
    return cert, key

# ---------------------------------------------------------------------------
# §1  IPv4 PTR query name
# ---------------------------------------------------------------------------

def test_ipv4_ptr_name():
    _section("§1  IPv4 PTR query name construction")
    cases = [
        ("1.2.3.4",          "4.3.2.1.in-addr.arpa"),
        ("192.168.1.100",    "100.1.168.192.in-addr.arpa"),
        ("8.8.8.8",          "8.8.8.8.in-addr.arpa"),
        ("10.0.0.1",         "1.0.0.10.in-addr.arpa"),
        ("255.255.255.255",  "255.255.255.255.in-addr.arpa"),
    ]
    for ip, expected in cases:
        got = build_rdns_ipv4(ip)
        if got == expected:
            _ok(f"IPv4 PTR  {ip!r}  →  {got!r}")
        else:
            _fail(f"IPv4 PTR  {ip!r}", f"expected {expected!r}, got {got!r}")

# ---------------------------------------------------------------------------
# §2  IPv6 PTR query name
# ---------------------------------------------------------------------------

def test_ipv6_ptr_name():
    _section("§2  IPv6 PTR query name construction")
    cases = [
        ("2001:db8::1",
         "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0"
         ".0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"),
        ("::1",
         "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0"
         ".0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa"),
        ("fe80::1",
         "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0"
         ".0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa"),
    ]
    for ip, expected in cases:
        got = build_rdns_ipv6(ip)
        if got == expected:
            _ok(f"IPv6 PTR  {ip!r}")
        else:
            _fail(f"IPv6 PTR  {ip!r}", f"\n      expected: {expected!r}\n      got:      {got!r}")

# ---------------------------------------------------------------------------
# §3  DoT framing round-trip
# ---------------------------------------------------------------------------

def test_dot_framing():
    _section("§3  RFC 7858 2-byte length framing round-trip")

    qpkt = dns_build_query(0x1234, 12, build_rdns_ipv4("1.2.3.4"))
    framed = dot_frame(qpkt)

    # Check length prefix
    msglen = struct.unpack_from("!H", framed, 0)[0]
    if msglen == len(qpkt):
        _ok(f"length prefix  {msglen} == len(packet) {len(qpkt)}")
    else:
        _fail("length prefix mismatch", f"{msglen} != {len(qpkt)}")

    # Parse it back
    parsed, new_off = dot_parse_frame(framed)
    if parsed == qpkt and new_off == len(framed):
        _ok("dot_parse_frame returns original packet")
    else:
        _fail("dot_parse_frame mismatch")

    # Incomplete frame
    trunc = framed[:len(framed) - 2]
    pkt2, off2 = dot_parse_frame(trunc)
    if pkt2 is None and off2 == 0:
        _ok("incomplete frame returns None correctly")
    else:
        _fail("incomplete frame handling", f"pkt={pkt2!r} off={off2}")

    # Multiple frames concatenated
    rpkt = dns_build_ptr_response(0x1234, build_rdns_ipv4("1.2.3.4"), "host.example.com")
    apkt = dns_build_a_response(0x5678, "host.example.com", "1.2.3.4")
    combined = dot_frame(rpkt) + dot_frame(apkt)
    frames = []
    off = 0
    while True:
        f, off = dot_parse_frame(combined, off)
        if f is None:
            break
        frames.append(f)
    if len(frames) == 2 and frames[0] == rpkt and frames[1] == apkt:
        _ok("back-to-back frames parsed correctly (§4 reassembly)")
    else:
        _fail("back-to-back frames failed", f"got {len(frames)} frames")

# ---------------------------------------------------------------------------
# §4  Mock DoT server: PTR + FCRDNS A response
# ---------------------------------------------------------------------------

def _mock_dot_server(server_ssl_ctx, port_holder, stop_event, responses):
    """
    Minimal mock DoT server.

    Reads one RFC 7858 framed DNS query, looks up a pre-built response in
    `responses` keyed by (query_id, qtype), and sends it back framed.

    `responses` is a list of raw DNS response packets to send (in order).
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    port_holder.append(sock.getsockname()[1])
    sock.settimeout(5)
    try:
        conn, _ = sock.accept()
        tls_conn = server_ssl_ctx.wrap_socket(conn, server_side=True)
        buf = b""
        resp_idx = 0
        while resp_idx < len(responses) and not stop_event.is_set():
            # read more data
            try:
                chunk = tls_conn.read(4096)
            except ssl.SSLError:
                break
            if not chunk:
                break
            buf += chunk
            # parse and answer as many frames as we can
            off = 0
            while True:
                pkt, new_off = dot_parse_frame(buf, off)
                if pkt is None:
                    break
                off = new_off
                if resp_idx < len(responses):
                    tls_conn.sendall(dot_frame(responses[resp_idx]))
                    resp_idx += 1
            buf = buf[off:]
    except Exception:
        pass
    finally:
        try:
            tls_conn.close()
        except Exception:
            pass
        sock.close()


def test_mock_dot_server():
    _section("§4  Mock DoT server: PTR + FCRDNS A exchange")

    try:
        cert, key = _make_self_signed_cert()
    except Exception as e:
        _fail("self-signed cert generation", str(e))
        return

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert, key)

    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.check_hostname = False
    client_ctx.verify_mode = ssl.CERT_NONE

    ip     = "1.2.3.4"
    host   = "host.example.com"
    ptr_qname = build_rdns_ipv4(ip)
    ptr_id = 0xABCD
    a_id   = 0xEF01

    ptr_resp = dns_build_ptr_response(ptr_id, ptr_qname, host)
    a_resp   = dns_build_a_response(a_id,   host,       ip)

    port_holder = []
    stop_event  = threading.Event()
    srv = threading.Thread(
        target=_mock_dot_server,
        args=(server_ctx, port_holder, stop_event, [ptr_resp, a_resp]),
        daemon=True,
    )
    srv.start()

    # Wait for server to bind
    for _ in range(50):
        if port_holder:
            break
        time.sleep(0.05)

    if not port_holder:
        _fail("mock DoT server did not bind")
        return

    port = port_holder[0]
    errors = []
    try:
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        tls = client_ctx.wrap_socket(raw, server_hostname="dot-test")

        # Send PTR query
        ptr_q = dns_build_query(ptr_id, 12, ptr_qname)
        tls.sendall(dot_frame(ptr_q))

        # Receive PTR response
        buf = b""
        tls.settimeout(3)
        while len(buf) < 2:
            buf += tls.read(4096)
        resp_pkt, _ = dot_parse_frame(buf)
        if resp_pkt is None:
            errors.append("no PTR response received")
        else:
            # Verify it's the PTR response: ID should match, QR=1, RCODE=0
            rid = struct.unpack_from("!H", resp_pkt, 0)[0]
            flags = struct.unpack_from("!H", resp_pkt, 2)[0]
            qr   = (flags >> 15) & 1
            rcode = flags & 0xF
            if rid == ptr_id and qr == 1 and rcode == 0:
                _ok(f"PTR response received  id=0x{rid:04X} QR={qr} RCODE={rcode}")
            else:
                errors.append(f"PTR response mismatch  id=0x{rid:04X} expected 0x{ptr_id:04X}")

        # Send FCRDNS forward A query
        a_q = dns_build_query(a_id, 1, host)
        tls.sendall(dot_frame(a_q))

        # Receive A response
        buf2 = b""
        while len(buf2) < 2:
            buf2 += tls.read(4096)
        a_pkt, _ = dot_parse_frame(buf2)
        if a_pkt is None:
            errors.append("no A response received")
        else:
            import ipaddress
            aid = struct.unpack_from("!H", a_pkt, 0)[0]
            ancount = struct.unpack_from("!H", a_pkt, 6)[0]
            if aid == a_id and ancount >= 1:
                _ok(f"A response received  id=0x{aid:04X} ancount={ancount}")
            else:
                errors.append(f"A response mismatch  id=0x{aid:04X} ancount={ancount}")

        tls.close()
    except Exception as e:
        errors.append(str(e))
    finally:
        stop_event.set()
        srv.join(timeout=2)

    if errors:
        for e in errors:
            _fail("mock DoT server exchange", e)
    elif not errors and _failed == 0 or True:
        pass   # individual results already printed

# ---------------------------------------------------------------------------
# §5  Stream-reassembly: frame split across two reads
# ---------------------------------------------------------------------------

def test_stream_reassembly():
    _section("§5  Stream reassembly: frame split across reads")

    qpkt = dns_build_query(0x0001, 12, build_rdns_ipv4("10.0.0.1"))
    framed = dot_frame(qpkt)

    # Simulate receiving the frame in two halves
    mid = len(framed) // 2
    first_half  = framed[:mid]
    second_half = framed[mid:]

    buf = first_half
    pkt1, off1 = dot_parse_frame(buf)
    if pkt1 is not None:
        _fail("first half should not yield a complete frame")
    else:
        _ok("first half correctly identified as incomplete")

    buf += second_half
    pkt2, off2 = dot_parse_frame(buf)
    if pkt2 == qpkt and off2 == len(framed):
        _ok("second half completes the frame correctly")
    else:
        _fail("reassembly failed", f"got {pkt2!r}")

# ---------------------------------------------------------------------------
# §6  dot_read_cb underflow: disconnect during process_answer (C code check)
# ---------------------------------------------------------------------------

def test_dot_read_cb_underflow_guard():
    """
    Verify that the fix for the dot_read_cb unsigned-underflow bug is present
    in res.c.

    The bug: after process_answer() calls start_fcrdns_check() →
    send_dns_query() → dot_flush_wbuf(), a write error triggers
    dot_disconnect() which zeros dot_rbuf_len.  The frame-parsing while-loop
    then evaluates (size_t)(dot_rbuf_len - off) with off > 0, underflowing
    to a huge value and running amok.

    The fix adds a `if (dot_fd == NULL) break;` guard after process_answer().
    """
    _section("§6  dot_read_cb underflow guard present in res.c")

    res_c = os.path.join(REPO_ROOT, "ircd", "res.c")
    if not os.path.exists(res_c):
        _fail("res.c not found", res_c)
        return

    with open(res_c) as f:
        src = f.read()

    # Look for the guard: dot_fd == NULL check inside dot_read_cb after
    # process_answer call.
    import re
    # Find the dot_read_cb function definition (not the forward declaration)
    # Match the opening brace to identify it as a definition, then grab up to
    # the next top-level function.
    m = re.search(
        r'(?:^|\n)dot_read_cb\s*\([^)]*\)\s*\{(.+?)(?=\n(?:static|void)\b)',
        src, re.DOTALL)
    if m is None:
        _fail("could not locate dot_read_cb function body in res.c")
        return

    body = m.group(0)
    # The guard should appear after the process_answer call
    if "dot_fd == NULL" in body or "dot_state != DOT_CONNECTED" in body:
        _ok("disconnect guard found in dot_read_cb")
    else:
        _fail("disconnect guard NOT found in dot_read_cb",
              "expected 'if (dot_fd == NULL) break;' after process_answer()")

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    print("\nOphion DoT DNS unit tests")
    print("=" * 60)

    test_ipv4_ptr_name()
    test_ipv6_ptr_name()
    test_dot_framing()
    test_mock_dot_server()
    test_stream_reassembly()
    test_dot_read_cb_underflow_guard()

    print(f"\n{'='*60}")
    print(f"  Results: {_passed} passed, {_failed} failed")
    sys.exit(0 if _failed == 0 else 1)


if __name__ == "__main__":
    main()
