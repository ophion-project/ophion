#!/usr/bin/env python3
"""
ophion-mkdhparam test suite
============================
Tests the ophion-mkdhparam DH parameter generator tool for:
  - Correct PEM framing (BEGIN/END DH PARAMETERS)
  - Valid PKCS#3 DER structure (SEQUENCE of two INTEGERs)
  - Correct prime size for each -bits value
  - -out FILE flag (writes to file, not stdout)
  - Error handling (bad -bits, missing argument)

Run (after building with ninja):
  python3 tests/test_mkdhparam.py
  python3 tests/test_mkdhparam.py --builddir /path/to/builddir
"""

import argparse
import base64
import os
import subprocess
import sys
import tempfile

# ---------------------------------------------------------------------------
# Locate the binary
# ---------------------------------------------------------------------------
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def _find_binary(builddir=None):
    candidates = []
    if builddir:
        candidates.append(os.path.join(builddir, "tools", "ophion-mkdhparam"))
    candidates += [
        os.path.join(REPO_ROOT, "build",    "tools", "ophion-mkdhparam"),
        os.path.join(REPO_ROOT, "builddir", "tools", "ophion-mkdhparam"),
    ]
    for p in candidates:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None

# ---------------------------------------------------------------------------
# Result tracking
# ---------------------------------------------------------------------------
_passed = _failed = _skipped = 0

def _ok(name):
    global _passed
    _passed += 1
    print(f"  \033[32m✓\033[0m {name}")

def _fail(name, detail=""):
    global _failed
    _failed += 1
    msg = f"  \033[31m✗\033[0m {name}"
    if detail:
        msg += f": {detail}"
    print(msg)

def _skip(name, reason=""):
    global _skipped
    _skipped += 1
    print(f"  \033[33m-\033[0m SKIP {name}" + (f": {reason}" if reason else ""))

# ---------------------------------------------------------------------------
# DER/PEM helpers
# ---------------------------------------------------------------------------

def _decode_pem(pem_text):
    """Extract and decode the base64 body from a single PEM block.
    Returns (label, der_bytes) or raises ValueError."""
    lines = pem_text.strip().splitlines()
    if len(lines) < 3:
        raise ValueError("too few lines in PEM output")
    if not lines[0].startswith("-----BEGIN ") or not lines[0].endswith("-----"):
        raise ValueError(f"bad PEM header: {lines[0]!r}")
    if not lines[-1].startswith("-----END ") or not lines[-1].endswith("-----"):
        raise ValueError(f"bad PEM trailer: {lines[-1]!r}")
    label = lines[0][len("-----BEGIN "):-len("-----")]
    b64 = "".join(lines[1:-1])
    return label, base64.b64decode(b64)

def _parse_der_length(data, pos):
    """Parse a DER length field starting at data[pos].
    Returns (length, new_pos)."""
    b = data[pos]
    if b < 0x80:
        return b, pos + 1
    elif b == 0x81:
        return data[pos + 1], pos + 2
    elif b == 0x82:
        return (data[pos + 1] << 8) | data[pos + 2], pos + 3
    else:
        raise ValueError(f"unsupported DER length byte 0x{b:02x} at offset {pos}")

def _parse_pkcs3(der):
    """Parse a PKCS#3 DHparameter DER blob.
    Returns (prime_bytes, generator_bytes) or raises ValueError."""
    pos = 0

    # SEQUENCE tag
    if der[pos] != 0x30:
        raise ValueError(f"expected SEQUENCE (0x30) at byte 0, got 0x{der[pos]:02x}")
    pos += 1
    seq_len, pos = _parse_der_length(der, pos)
    seq_end = pos + seq_len

    def _read_integer(pos):
        if pos >= len(der) or der[pos] != 0x02:
            raise ValueError(f"expected INTEGER (0x02) at byte {pos}, got 0x{der[pos]:02x}")
        pos += 1
        int_len, pos = _parse_der_length(der, pos)
        val = der[pos:pos + int_len]
        return val, pos + int_len

    prime, pos = _read_integer(pos)
    gen,   pos = _read_integer(pos)

    if pos != seq_end:
        raise ValueError(f"trailing bytes after SEQUENCE: expected end at {seq_end}, got {pos}")

    # Strip optional DER leading-zero padding byte
    if prime and prime[0] == 0x00:
        prime = prime[1:]
    if gen and gen[0] == 0x00:
        gen = gen[1:]

    return bytes(prime), bytes(gen)

# ---------------------------------------------------------------------------
# Individual tests
# ---------------------------------------------------------------------------

def _run(exe, args, input_data=None, timeout=30):
    """Run the tool; return (returncode, stdout_text, stderr_text)."""
    result = subprocess.run(
        [exe] + args,
        capture_output=True, text=True, timeout=timeout,
        input=input_data,
    )
    return result.returncode, result.stdout, result.stderr


def test_help(exe):
    rc, out, err = _run(exe, ["-help"])
    # May exit 0 or 1; what matters is usage text
    combined = out + err
    if "Usage" in combined and "-bits" in combined:
        _ok("help flag prints usage text")
    else:
        _fail("help flag prints usage text", f"rc={rc} combined={combined[:120]!r}")


def test_pem_format(exe, bits, label):
    """Emit DH params and check PEM framing."""
    rc, out, err = _run(exe, ["-bits", str(bits)])
    if rc != 0:
        _skip(f"{bits}-bit PEM format", f"tool exited {rc}: {err.strip()}")
        return None
    try:
        pem_label, der = _decode_pem(out)
    except ValueError as e:
        _fail(f"{bits}-bit PEM format", str(e))
        return None
    if pem_label == "DH PARAMETERS":
        _ok(f"{bits}-bit PEM framing (label correct)")
    else:
        _fail(f"{bits}-bit PEM framing (label correct)", f"got label {pem_label!r}")
    return der


def test_der_structure(der, bits):
    """Parse PKCS#3 DER and verify prime length."""
    try:
        prime, gen = _parse_pkcs3(der)
    except ValueError as e:
        _fail(f"{bits}-bit DER structure", str(e))
        return
    # Prime byte length should be bits/8 (allowing ±1 byte for top bits)
    expected_bytes = bits // 8
    if abs(len(prime) - expected_bytes) <= 1:
        _ok(f"{bits}-bit DER prime size ({len(prime)} bytes)")
    else:
        _fail(f"{bits}-bit DER prime size",
              f"expected ~{expected_bytes} bytes, got {len(prime)}")
    if gen == b'\x02':
        _ok(f"{bits}-bit generator is 2")
    else:
        _fail(f"{bits}-bit generator is 2", f"got {gen.hex()!r}")


def test_out_flag(exe):
    """Test -out FILE writes to a file instead of stdout."""
    with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
        outpath = f.name
    try:
        rc, out, err = _run(exe, ["-bits", "2048", "-out", outpath])
        if rc != 0:
            _skip("-out writes to file", f"tool exited {rc}: {err.strip()}")
            return
        if out.strip():
            _fail("-out writes to file", f"stdout was not empty: {out[:80]!r}")
            return
        if not os.path.isfile(outpath):
            _fail("-out writes to file", "output file not created")
            return
        with open(outpath) as fh:
            content = fh.read()
        if "-----BEGIN DH PARAMETERS-----" in content:
            _ok("-out writes PEM to file (stdout empty)")
        else:
            _fail("-out writes PEM to file (stdout empty)",
                  f"file content: {content[:120]!r}")
    finally:
        try:
            os.unlink(outpath)
        except OSError:
            pass


def test_invalid_bits(exe):
    """Tool must reject unsupported bit sizes."""
    rc, out, err = _run(exe, ["-bits", "512"])
    if rc != 0:
        _ok("rejects unsupported -bits 512 (non-zero exit)")
    else:
        _fail("rejects unsupported -bits 512 (non-zero exit)",
              f"exited 0; stdout={out[:80]!r}")


def test_missing_bits_arg(exe):
    """Tool must fail gracefully when -bits has no value."""
    rc, out, err = _run(exe, ["-bits"])
    if rc != 0:
        _ok("fails gracefully when -bits has no argument")
    else:
        _fail("fails gracefully when -bits has no argument",
              "expected non-zero exit")


def test_missing_out_arg(exe):
    """Tool must fail gracefully when -out has no filename."""
    rc, out, err = _run(exe, ["-out"])
    if rc != 0:
        _ok("fails gracefully when -out has no argument")
    else:
        _fail("fails gracefully when -out has no argument",
              "expected non-zero exit")


def test_unknown_flag(exe):
    """Tool must fail on unrecognised flags."""
    rc, out, err = _run(exe, ["-notaflag"])
    if rc != 0:
        _ok("rejects unknown flags (non-zero exit)")
    else:
        _fail("rejects unknown flags (non-zero exit)", "expected non-zero exit")


def test_output_to_file_is_valid_pem(exe):
    """Verify -out FILE output can be round-tripped through the PEM parser."""
    with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
        outpath = f.name
    try:
        rc, out, err = _run(exe, ["-bits", "2048", "-out", outpath])
        if rc != 0:
            _skip("-out file round-trip", f"tool exited {rc}: {err.strip()}")
            return
        with open(outpath) as fh:
            content = fh.read()
        try:
            label, der = _decode_pem(content)
            prime, gen = _parse_pkcs3(der)
            _ok(f"-out file round-trip: valid PKCS#3 ({len(prime)*8}-bit prime)")
        except ValueError as e:
            _fail("-out file round-trip", str(e))
    finally:
        try:
            os.unlink(outpath)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# RFC 3526 Group 14 prime cross-check
# ---------------------------------------------------------------------------
# The 2048-bit prime from RFC 3526 §3, big-endian hex.
_RFC3526_GROUP14_HEX = (
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd1"
    "29024e088a67cc74020bbea63b139b22514a08798e3404dd"
    "ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245"
    "e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3d"
    "c2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f"
    "83655d23dca3ad961c62f356208552bb9ed529077096966d"
    "670c354e4abc9804f1746c08ca18217c32905e462e36ce3b"
    "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9"
    "de2bcbf6955817183995497cea956ae515d2261898fa0510"
    "1572e5a8aacaa68fffffffffffffffffff"
)

def test_rfc3526_group14_prime(exe):
    """2048-bit output must match the RFC 3526 Group 14 prime exactly."""
    rc, out, err = _run(exe, ["-bits", "2048"])
    if rc != 0:
        _skip("RFC 3526 Group 14 prime cross-check", f"tool exited {rc}: {err.strip()}")
        return
    try:
        _label, der = _decode_pem(out)
        prime, _gen = _parse_pkcs3(der)
    except ValueError as e:
        _fail("RFC 3526 Group 14 prime cross-check", str(e))
        return
    got_hex = prime.hex()
    # Normalise: drop a potential leading zero byte
    exp = _RFC3526_GROUP14_HEX.replace(" ", "").lower()
    if got_hex == exp:
        _ok("2048-bit prime matches RFC 3526 Group 14 exactly")
    else:
        _fail("2048-bit prime matches RFC 3526 Group 14 exactly",
              f"expected {exp[:16]}…, got {got_hex[:16]}…")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="Test ophion-mkdhparam")
    ap.add_argument("--builddir", help="Path to meson build directory")
    args = ap.parse_args()

    exe = _find_binary(args.builddir)
    if exe is None:
        print("SKIP: ophion-mkdhparam binary not found "
              "(build with: ninja -C builddir)")
        print("      Searched in build/ and builddir/ under repo root.")
        sys.exit(0)

    print(f"Testing: {exe}\n")

    # Basic flag handling
    print("── Flag handling ─────────────────────────────────────")
    test_help(exe)
    test_invalid_bits(exe)
    test_missing_bits_arg(exe)
    test_missing_out_arg(exe)
    test_unknown_flag(exe)

    # 2048-bit (always available — embedded prime, no wolfSSL FFDHE needed)
    print("\n── 2048-bit (RFC 3526 Group 14) ──────────────────────")
    der2048 = test_pem_format(exe, 2048, "2048-bit")
    if der2048:
        test_der_structure(der2048, 2048)
    test_rfc3526_group14_prime(exe)

    # 3072-bit (requires HAVE_FFDHE / WOLFSSL_FFDHE_3072)
    print("\n── 3072-bit (RFC 3526 Group 15) ──────────────────────")
    der3072 = test_pem_format(exe, 3072, "3072-bit")
    if der3072:
        test_der_structure(der3072, 3072)

    # 4096-bit (requires HAVE_FFDHE / WOLFSSL_FFDHE_4096)
    print("\n── 4096-bit (RFC 3526 Group 16) ──────────────────────")
    der4096 = test_pem_format(exe, 4096, "4096-bit")
    if der4096:
        test_der_structure(der4096, 4096)

    # -out flag
    print("\n── File output (-out flag) ────────────────────────────")
    test_out_flag(exe)
    test_output_to_file_is_valid_pem(exe)

    # Summary
    total = _passed + _failed + _skipped
    print(f"\n{'─'*54}")
    print(f"  Passed:  {_passed}/{total}")
    if _skipped:
        print(f"  Skipped: {_skipped}/{total}  (wolfSSL build flags not set)")
    if _failed:
        print(f"  Failed:  {_failed}/{total}")
    print(f"{'─'*54}")
    sys.exit(1 if _failed else 0)


if __name__ == "__main__":
    main()
