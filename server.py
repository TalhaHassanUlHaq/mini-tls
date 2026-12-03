"""
server.py — Mini-TLS 1.2 Server
================================
Your job: implement the 9-step handshake and encrypted application data.

Handshake sequence (server perspective):
  ← ClientHello
  → ServerHello
  → Certificate
  → ServerHelloDone
  ← ClientKeyExchange
  ← ChangeCipherSpec
  ← Finished             (encrypted, verify it!)
  → ChangeCipherSpec
  → Finished             (encrypted)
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
    generate_rsa_keypair, export_pubkey, rsa_decrypt,
    _pack3, _unpack3,
    TLS_VERSION, CIPHER_SUITE,
)


def run_server(host: str = "0.0.0.0", port: int = 4433):
    private_key  = generate_rsa_keypair()
    pubkey_bytes = export_pubkey(private_key)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(1)
    print(f"[Server] Listening on {host}:{port} …")

    conn, addr = srv.accept()
    print(f"[Server] Connection from {addr}")

    transcript = Transcript()

    # ── Step 1: Receive ClientHello ────────────────────────────────────────────
    # TODO: Read a record, parse the handshake message
    # Assert content type = HANDSHAKE and message type = CLIENT_HELLO
    # Add to transcript
    ctype, rec = recv_record(conn)
    if ctype != ContentType.HANDSHAKE:
        raise ValueError("Expected HANDSHAKE for ClientHello")
    hs_type, body, rest = parse_handshake(rec)
    if hs_type != HandshakeType.CLIENT_HELLO or rest:
        raise ValueError("Malformed ClientHello")
    transcript.add(rec)
    if body[:2] != TLS_VERSION:
        raise ValueError("ClientHello version mismatch")
    client_random = body[2:34]

    print(f"[Server] ← ClientHello  client_random={client_random.hex()}")

    # ── Step 2: Send ServerHello ───────────────────────────────────────────────
    server_random = os.urandom(32)

    # TODO: Build server_hello_body with:
    #   - TLS_VERSION
    #   - server_random
    #   - session_id length = 0  (\x00)
    #   - CIPHER_SUITE
    #   - compression_method = null (\x00)
    # Wrap, send, add to transcript
    server_hello_body = TLS_VERSION + server_random + b"\x00" + CIPHER_SUITE + b"\x00"
    server_hello = wrap_handshake(HandshakeType.SERVER_HELLO, server_hello_body)
    send_record(conn, ContentType.HANDSHAKE, server_hello)
    transcript.add(server_hello)

    print(f"[Server] → ServerHello  server_random={server_random.hex()}")

    # ── Step 3: Send Certificate ───────────────────────────────────────────────
    # TODO: Build cert_body with the wire format:
    #   _pack3(len(pubkey_bytes) + 3)  — total list length
    #   _pack3(len(pubkey_bytes))      — single cert length
    #   pubkey_bytes                   — the DER-encoded public key
    # Wrap, send, add to transcript
    cert_body = _pack3(len(pubkey_bytes) + 3) + _pack3(len(pubkey_bytes)) + pubkey_bytes
    cert_msg = wrap_handshake(HandshakeType.CERTIFICATE, cert_body)
    send_record(conn, ContentType.HANDSHAKE, cert_msg)
    transcript.add(cert_msg)

    print(f"[Server] → Certificate  ({len(pubkey_bytes)} bytes)")

    # ── Step 4: Send ServerHelloDone ──────────────────────────────────────────
    # TODO: Send an empty ServerHelloDone message, add to transcript
    shd_msg = wrap_handshake(HandshakeType.SERVER_HELLO_DONE, b"")
    send_record(conn, ContentType.HANDSHAKE, shd_msg)
    transcript.add(shd_msg)

    print(f"[Server] → ServerHelloDone")

    # ── Step 5: Receive ClientKeyExchange ─────────────────────────────────────
    # TODO: Read a record, parse the handshake message
    # Decrypt with rsa_decrypt()
    # Add raw record to transcript
    ctype, rec = recv_record(conn)
    if ctype != ContentType.HANDSHAKE:
        raise ValueError("Expected HANDSHAKE for ClientKeyExchange")
    hs_type, body, rest = parse_handshake(rec)
    if hs_type != HandshakeType.CLIENT_KEY_EXCHANGE or rest:
        raise ValueError("Malformed ClientKeyExchange")
    transcript.add(rec)
    enc_len = struct.unpack(">H", body[:2])[0]
    encrypted_pms = body[2:2 + enc_len]
    pre_master_secret = rsa_decrypt(private_key, encrypted_pms)

    print(f"[Server] ← ClientKeyExchange")

    # ── Key Derivation ─────────────────────────────────────────────────────────
    # TODO: Derive master_secret using prf()
    # Then call derive_keys() to get c_mac, s_mac, c_key, s_key
    master_secret = prf(pre_master_secret, "master secret", client_random + server_random, 48)
    c_mac, s_mac, c_key, s_key = derive_keys(master_secret, server_random, client_random)

    print(f"[Server] master_secret={master_secret.hex()}")

    # ── Step 6: Receive ChangeCipherSpec ──────────────────────────────────────
    # TODO: Read and assert ContentType.CHANGE_CIPHER_SPEC
    ctype, ccs = recv_record(conn)
    if ctype != ContentType.CHANGE_CIPHER_SPEC or ccs != b"\x01":
        raise ValueError("Expected valid ChangeCipherSpec from client")

    print(f"[Server] ← ChangeCipherSpec")

    # ── Step 7: Receive and verify client Finished ───────────────────────────
    # TODO: Read and decrypt the record (seq=0, use c_key/c_mac)
    # Parse the handshake message, assert type = FINISHED
    # Compute expected verify_data with finished_verify_data()
    # Compare with hmac.compare_digest() — raise ValueError if mismatch
    # Add the PLAINTEXT finished message to transcript AFTER verifying
    ctype, rec = recv_record(conn)
    if ctype != ContentType.HANDSHAKE:
        raise ValueError("Expected HANDSHAKE for client Finished")
    plain_finished = decrypt_record(c_key, c_mac, 0, ContentType.HANDSHAKE, rec)
    hs_type, body, rest = parse_handshake(plain_finished)
    if hs_type != HandshakeType.FINISHED or rest:
        raise ValueError("Malformed client Finished")
    expected_vd = finished_verify_data(master_secret, "client finished", transcript.digest())
    if not hmac.compare_digest(body, expected_vd):
        raise ValueError("Client Finished verify_data mismatch")
    transcript.add(plain_finished)

    print(f"[Server] ← Finished  ✓ verified")

    # ── Step 8: Send ChangeCipherSpec ─────────────────────────────────────────
    # TODO: Send a record with ContentType.CHANGE_CIPHER_SPEC and payload b'\x01'
    send_record(conn, ContentType.CHANGE_CIPHER_SPEC, b"\x01")

    print(f"[Server] → ChangeCipherSpec")

    # ── Step 9: Send server Finished ──────────────────────────────────────────
    # TODO: Compute verify_data with finished_verify_data()
    # Wrap into a Finished handshake message
    # Encrypt with encrypt_record() using seq=0
    # Send it
    verify_data = finished_verify_data(master_secret, "server finished", transcript.digest())
    finished_msg = wrap_handshake(HandshakeType.FINISHED, verify_data)
    enc_finished = encrypt_record(s_key, s_mac, 0, ContentType.HANDSHAKE, finished_msg)
    send_record(conn, ContentType.HANDSHAKE, enc_finished)

    print(f"[Server] → Finished")
    print(f"[Server] ══ Handshake complete ══")

    # ── Application Data ───────────────────────────────────────────────────────
    # Sequence numbers: Finished used seq=0, so app data starts at seq=1
    c_seq = s_seq = 1

    while True:
        try:
            ctype, data = recv_record(conn)
        except ConnectionError:
            break

        if ctype == ContentType.APPLICATION_DATA:
            # TODO: Decrypt the incoming record (use c_key/c_mac, c_seq)
            # Print the message, increment c_seq
            # Encrypt and send back "Echo: <message>" (use s_key/s_mac, s_seq)
            # Increment s_seq
            plaintext = decrypt_record(c_key, c_mac, c_seq, ContentType.APPLICATION_DATA, data)
            c_seq += 1
            msg = plaintext.decode(errors="replace")
            print(f"[Server] ← {msg}")

            reply = f"Echo: {msg}".encode()
            encrypted = encrypt_record(
                s_key,
                s_mac,
                s_seq,
                ContentType.APPLICATION_DATA,
                reply,
            )
            send_record(conn, ContentType.APPLICATION_DATA, encrypted)
            s_seq += 1

        elif ctype == ContentType.ALERT:
            print("[Server] Received alert — closing")
            break

    conn.close()
    srv.close()
    print("[Server] Connection closed")


if __name__ == "__main__":
    run_server()
