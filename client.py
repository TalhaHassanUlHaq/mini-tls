"""
client.py — Mini-TLS 1.2 Client
================================
Your job: implement the 9-step handshake and encrypted application data.

Handshake sequence (client perspective):
  → ClientHello
  ← ServerHello
  ← Certificate
  ← ServerHelloDone
  → ClientKeyExchange
  → ChangeCipherSpec
  → Finished             (encrypted)
  ← ChangeCipherSpec
  ← Finished             (encrypted, verify it!)
  ↔ ApplicationData      (encrypted)
"""

import os
import hmac
import struct
import socket

from mini_tls import (
    ContentType, HandshakeType,
    send_record, recv_record,
    wrap_handshake, parse_handshake,
    prf, derive_keys,
    encrypt_record, decrypt_record,
    finished_verify_data,
    Transcript,
    rsa_encrypt, import_pubkey,
    _pack3, _unpack3,
    TLS_VERSION, CIPHER_SUITE,
)

# 161.118.182.91
def run_client(host: str = "161.118.182.91", port: int = 4433):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((host, port))
    print(f"[Client] Connected to {host}:{port}")

    transcript = Transcript()

    # ── Step 1: Send ClientHello ───────────────────────────────────────────────
    client_random = os.urandom(32)

    # TODO: Build client_hello_body with:
    #   - TLS version (TLS_VERSION)
    #   - client_random
    #   - session_id length = 0       (1 byte: \x00)
    #   - cipher_suites length = 2    (2 bytes: \x00\x02)
    #   - cipher suite                (CIPHER_SUITE)
    #   - compression_methods = null  (\x01\x00)
    client_hello_body = (
        TLS_VERSION
        + client_random
        + b"\x00"
        + struct.pack(">H", 2)
        + CIPHER_SUITE
        + b"\x01\x00"
    )

    client_hello = wrap_handshake(HandshakeType.CLIENT_HELLO, client_hello_body)
    send_record(sock, ContentType.HANDSHAKE, client_hello)
    transcript.add(client_hello)

    print(f"[Client] → ClientHello  client_random={client_random.hex()}")

    # ── Step 2: Receive ServerHello ───────────────────────────────────────────
    # TODO: Read a record, parse the handshake message
    # Add to transcript
    ctype, rec = recv_record(sock)
    if ctype != ContentType.HANDSHAKE:
        raise ValueError("Expected HANDSHAKE for ServerHello")
    hs_type, body, rest = parse_handshake(rec)
    if hs_type != HandshakeType.SERVER_HELLO or rest:
        raise ValueError("Malformed ServerHello")
    transcript.add(rec)
    if body[:2] != TLS_VERSION:
        raise ValueError("ServerHello version mismatch")
    server_random = body[2:34]

    print(f"[Client] ← ServerHello  server_random={server_random.hex()}")

    # ── Step 3: Receive Certificate ───────────────────────────────────────────
    # TODO: Read a record, parse the handshake message
    # Load the public key with import_pubkey()
    # Add to transcript
    ctype, rec = recv_record(sock)
    if ctype != ContentType.HANDSHAKE:
        raise ValueError("Expected HANDSHAKE for Certificate")
    hs_type, body, rest = parse_handshake(rec)
    if hs_type != HandshakeType.CERTIFICATE or rest:
        raise ValueError("Malformed Certificate")
    transcript.add(rec)
    total_len = _unpack3(body[:3])
    cert_list = body[3:3 + total_len]
    cert_len = _unpack3(cert_list[:3])
    cert_der = cert_list[3:3 + cert_len]
    server_pubkey = import_pubkey(cert_der)

    print(f"[Client] ← Certificate")

    # ── Step 4: Receive ServerHelloDone ──────────────────────────────────────
    ctype, rec = recv_record(sock)
    if ctype != ContentType.HANDSHAKE:
        raise ValueError("Expected HANDSHAKE for ServerHelloDone")
    hs_type, body, rest = parse_handshake(rec)
    if hs_type != HandshakeType.SERVER_HELLO_DONE or body != b"" or rest:
        raise ValueError("Malformed ServerHelloDone")
    transcript.add(rec)

    print(f"[Client] ← ServerHelloDone")

    # ── Step 5: Send ClientKeyExchange ────────────────────────────────────────
    # TODO: Build pre_master_secret = TLS_VERSION + 46 random bytes
    # Encrypt it
    # Wrap, send, add to transcript
    pre_master_secret = TLS_VERSION + os.urandom(46)
    encrypted_pms = rsa_encrypt(server_pubkey, pre_master_secret)
    cke_body = struct.pack(">H", len(encrypted_pms)) + encrypted_pms
    cke_msg = wrap_handshake(HandshakeType.CLIENT_KEY_EXCHANGE, cke_body)
    send_record(sock, ContentType.HANDSHAKE, cke_msg)
    transcript.add(cke_msg)

    print(f"[Client] → ClientKeyExchange")

    # ── Key Derivation ─────────────────────────────────────────────────────────
    # TODO: Derive master_secret using prf()
    #   label = "master secret", seed = client_random + server_random, length = 48
    # Then call derive_keys() to get c_mac, s_mac, c_key, s_key
    master_secret = prf(pre_master_secret, "master secret", client_random + server_random, 48)
    c_mac, s_mac, c_key, s_key = derive_keys(master_secret, server_random, client_random)

    print(f"[Client] master_secret={master_secret.hex()}")

    # ── Step 6: Send ChangeCipherSpec ─────────────────────────────────────────
    send_record(sock, ContentType.CHANGE_CIPHER_SPEC, b"\x01")

    print(f"[Client] → ChangeCipherSpec")

    # ── Step 7: Send client Finished ──────────────────────────────────────────
    verify_data = finished_verify_data(master_secret, "client finished", transcript.digest())
    finished_msg = wrap_handshake(HandshakeType.FINISHED, verify_data)
    enc_finished = encrypt_record(c_key, c_mac, 0, ContentType.HANDSHAKE, finished_msg)
    send_record(sock, ContentType.HANDSHAKE, enc_finished)
    transcript.add(finished_msg)

    print(f"[Client] → Finished")

    # ── Step 8: Receive ChangeCipherSpec ─────────────────────────────────────
    ctype, ccs = recv_record(sock)
    if ctype != ContentType.CHANGE_CIPHER_SPEC or ccs != b"\x01":
        raise ValueError("Expected valid ChangeCipherSpec from server")

    print(f"[Client] ← ChangeCipherSpec")

    # ── Step 9: Receive and verify server Finished ───────────────────────────
    ctype, rec = recv_record(sock)
    if ctype != ContentType.HANDSHAKE:
        raise ValueError("Expected HANDSHAKE for server Finished")
    plain_finished = decrypt_record(s_key, s_mac, 0, ContentType.HANDSHAKE, rec)
    hs_type, body, rest = parse_handshake(plain_finished)
    if hs_type != HandshakeType.FINISHED or rest:
        raise ValueError("Malformed server Finished")
    expected_vd = finished_verify_data(master_secret, "server finished", transcript.digest())
    if not hmac.compare_digest(body, expected_vd):
        raise ValueError("Server Finished verify_data mismatch")

    print(f"[Client] ← Finished  ✓ verified")
    print(f"[Client] ══ Handshake complete ══")

    # ── Application Data ───────────────────────────────────────────────────────
    # Sequence numbers: Finished used seq=0, so app data starts at seq=1
    c_seq = s_seq = 1

    messages = ["Hello!", "Is this secure?", "Goodbye."]

    for msg in messages:
        # TODO: Encrypt and send each message (ContentType.APPLICATION_DATA)
        # Then receive, decrypt, and print the server's reply
        # Remember to increment c_seq after each send, s_seq after each receive
        encrypted = encrypt_record(
            c_key,
            c_mac,
            c_seq,
            ContentType.APPLICATION_DATA,
            msg.encode(),
        )
        send_record(sock, ContentType.APPLICATION_DATA, encrypted)
        c_seq += 1

        ctype, rec = recv_record(sock)
        if ctype != ContentType.APPLICATION_DATA:
            raise ValueError("Expected APPLICATION_DATA from server")
        reply = decrypt_record(
            s_key,
            s_mac,
            s_seq,
            ContentType.APPLICATION_DATA,
            rec,
        )
        s_seq += 1
        print(f"[Client] ← {reply.decode(errors='replace')}")

    sock.close()
    print("[Client] Done")


if __name__ == "__main__":
    run_client()
