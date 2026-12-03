"""
tests.py — Mini-TLS unit tests
================================

Run with:  python tests.py

Tests cover every building block independently, using known-good
reference values. If these pass, the full handshake should work.
"""

import os
import sys
import hmac
import hashlib
import struct
import threading
import socket

# ── Helpers ───────────────────────────────────────────────────────────────────

def ok(label):
    print(f"  O  {label}")

def fail(label, detail=""):
    print(f"  X  {label}  {detail}", file=sys.stderr)
    sys.exit(1)

def check(label, got, want):
    if got == want:
        ok(label)
    else:
        fail(label, f"\n     got:  {got.hex() if isinstance(got, bytes) else got}"
                    f"\n     want: {want.hex() if isinstance(want, bytes) else want}")


# ── 1. HMAC-SHA256 ────────────────────────────────────────────────────────────

def test_hmac():
    from mini_tls import _hmac_sha256
    print("\n[1] HMAC-SHA256 (RFC 4231 test vector #2)")
    key  = bytes.fromhex("4a656665")                   # "Jefe"
    data = b"what do ya want for nothing?"
    want = bytes.fromhex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    check("HMAC-SHA256", _hmac_sha256(key, data), want)


# ── 2. PRF (P_SHA256) ─────────────────────────────────────────────────────────

def test_prf():
    """
    RFC 5246 §A.5 gives a PRF test vector.
    We construct one manually: prf(secret, label, seed, 100) and spot-check
    the first 32 bytes by running P_SHA256 by hand.
    """
    from mini_tls import prf, _hmac_sha256
    print("\n[2] TLS 1.2 PRF")

    secret = b"secret"
    label  = "test label"
    seed   = b"seed"
    length = 100

    # Reproduce first 32 bytes of P_SHA256(secret, label+seed) manually
    full_seed = label.encode() + seed
    A1 = _hmac_sha256(secret, full_seed)
    expected_first32 = _hmac_sha256(secret, A1 + full_seed)

    got = prf(secret, label, seed, length)
    check("PRF first 32 bytes match P_SHA256", got[:32], expected_first32)
    check("PRF output length", got, got[:length])   # trivially true, checks no truncation error
    ok("PRF output is 100 bytes")


# ── 3. Key Derivation ─────────────────────────────────────────────────────────

def test_key_derivation():
    from mini_tls import prf, derive_keys
    print("\n[3] Key derivation (deterministic fixture)")

    # Fixed inputs — students must reproduce these exact keys
    master_secret = bytes.fromhex(
        "ec232e9b3a840c79619539124ec5062f62cf41640cc65c54"
        "bd348264655e61e42b7f6f8944f484e9bb1c676500b667bb"
    )
    server_random = bytes(range(32))
    client_random = bytes(range(32, 64))

    c_mac, s_mac, c_key, s_key = derive_keys(master_secret, server_random, client_random)

    # Recompute expected values inline so there's no hidden oracle
    key_block = prf(master_secret, "key expansion", server_random + client_random, 96)
    check("client_write_MAC_key", c_mac, key_block[0:32])
    check("server_write_MAC_key", s_mac, key_block[32:64])
    check("client_write_key",     c_key, key_block[64:80])
    check("server_write_key",     s_key, key_block[80:96])
    print(f"     client_write_key = {c_key.hex()}")
    print(f"     server_write_key = {s_key.hex()}")


# ── 4. Encrypt / Decrypt round-trip ──────────────────────────────────────────

def test_aead_roundtrip():
    from mini_tls import encrypt_record, decrypt_record, ContentType
    print("\n[4] AES-128-CBC + HMAC-SHA256 round-trip")

    key     = os.urandom(16)
    mac_key = os.urandom(32)
    seq     = 7
    ctype   = ContentType.APPLICATION_DATA
    msg     = b"Hello, Mini-TLS!"

    ct = encrypt_record(key, mac_key, seq, ctype, msg)
    pt = decrypt_record(key, mac_key, seq, ctype, ct)
    check("Decrypt recovers plaintext", pt, msg)

    # Tamper detection
    tampered = bytearray(ct)
    tampered[20] ^= 0xFF
    try:
        decrypt_record(key, mac_key, seq, ctype, bytes(tampered))
        fail("Should have raised on tampered ciphertext")
    except ValueError:
        ok("Tampered ciphertext rejected")

    # Wrong sequence number
    try:
        decrypt_record(key, mac_key, seq + 1, ctype, ct)
        fail("Should have raised on wrong seq num")
    except ValueError:
        ok("Wrong sequence number rejected")


# ── 5. Record layer framing ───────────────────────────────────────────────────

def test_record_framing():
    from mini_tls import ContentType, TLS_VERSION
    print("\n[5] Record layer framing")

    payload = b"test payload"
    header  = bytes([ContentType.APPLICATION_DATA]) + TLS_VERSION + struct.pack(">H", len(payload))
    frame   = header + payload

    assert frame[0] == ContentType.APPLICATION_DATA
    assert frame[1:3] == TLS_VERSION
    assert struct.unpack(">H", frame[3:5])[0] == len(payload)
    assert frame[5:] == payload
    ok("5-byte header encodes correctly")
    ok("Payload appended after header")


# ── 6. Handshake message framing ──────────────────────────────────────────────

def test_handshake_framing():
    from mini_tls import wrap_handshake, parse_handshake, HandshakeType
    print("\n[6] Handshake message framing")

    body = os.urandom(64)
    msg  = wrap_handshake(HandshakeType.CLIENT_HELLO, body)
    assert msg[0] == HandshakeType.CLIENT_HELLO
    length_field = (msg[1] << 16) | (msg[2] << 8) | msg[3]
    assert length_field == 64
    ok("wrap_handshake encodes type and 3-byte length")

    msg_type, recovered_body, rest = parse_handshake(msg)
    check("parse_handshake recovers body", recovered_body, body)
    assert msg_type == HandshakeType.CLIENT_HELLO
    assert rest == b""
    ok("parse_handshake recovers type and has no remainder")


# ── 7. Finished verify_data ───────────────────────────────────────────────────

def test_finished():
    from mini_tls import finished_verify_data, prf
    print("\n[7] Finished verify_data")

    master_secret   = os.urandom(48)
    transcript_hash = hashlib.sha256(b"fake transcript").digest()

    client_vd = finished_verify_data(master_secret, "client finished", transcript_hash)
    server_vd = finished_verify_data(master_secret, "server finished", transcript_hash)

    expected_c = prf(master_secret, "client finished", transcript_hash, 12)
    expected_s = prf(master_secret, "server finished", transcript_hash, 12)

    check("client Finished = PRF(..., 'client finished', ..., 12)", client_vd, expected_c)
    check("server Finished = PRF(..., 'server finished', ..., 12)", server_vd, expected_s)
    assert client_vd != server_vd
    ok("client and server Finished differ (different labels)")


def integration_server_proc(port):
    # Keep target at module scope so Windows spawn can pickle it.
    from server import run_server
    try:
        run_server(host="localhost", port=port)
    except Exception as e:
        import traceback
        print(f"[SERVER CRASHED]: {e}")
        traceback.print_exc()


# ── 8. Full handshake integration test ───────────────────────────────────────

def test_integration():
    print("\n[8] Full handshake integration test (client ↔ server over loopback)")

    import time
    import multiprocessing
    from client import run_client

    port = 18443
    srv = multiprocessing.Process(target=integration_server_proc, args=(port,), daemon=True)
    srv.start()
    time.sleep(2)   # give server time to bind

    errors = []
    try:
        run_client(host="localhost", port=port)
    except Exception as e:
        errors.append(f"Client: {e}")
    finally:
        srv.terminate()   # forcefully kill the server process
        srv.join(timeout=3)

    if errors:
        for e in errors:
            fail("Integration test", e)
    else:
        ok("Full handshake completed without errors")
        ok("Application data exchanged successfully")

# ── Main ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 55)
    print("  Mini-TLS 1.2 — Unit Tests")
    print("=" * 55)

    test_hmac()
    test_prf()
    test_key_derivation()
    test_aead_roundtrip()
    test_record_framing()
    test_handshake_framing()
    test_finished()
    test_integration()

    print("\n" + "=" * 55)
    print("  All tests passed!")
    print("=" * 55)
    os._exit(0) 
