"""
mini_tls.py — Shared protocol code for Mini-TLS 1.2
=====================================================

Implements a simplified TLS 1.2 using:
  - RSA-2048 key exchange (PKCS#1 v1.5)
  - TLS_RSA_WITH_AES_128_CBC_SHA256 cipher suite
  - HMAC-SHA256 MAC
  - TLS 1.2 PRF (P_SHA256)

Wire format follows RFC 5246 closely, but certificates are simplified
to raw DER-encoded public keys (no full X.509 chain).
"""

import os
import hmac as _hmac
import hashlib
import struct
import socket
from enum import IntEnum

from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


# ── Constants ─────────────────────────────────────────────────────────────────

TLS_VERSION = b'\x03\x03'                # TLS 1.2 on the wire
CIPHER_SUITE = b'\x00\x3C'              # TLS_RSA_WITH_AES_128_CBC_SHA256
MAC_LEN  = 32                            # HMAC-SHA256 output
KEY_LEN  = 16                            # AES-128
BLOCK_LEN = 16                           # AES block size


class ContentType(IntEnum):
    CHANGE_CIPHER_SPEC = 20
    ALERT              = 21
    HANDSHAKE          = 22
    APPLICATION_DATA   = 23


class HandshakeType(IntEnum):
    CLIENT_HELLO      = 1
    SERVER_HELLO      = 2
    CERTIFICATE       = 11
    SERVER_HELLO_DONE = 14
    CLIENT_KEY_EXCHANGE = 16
    FINISHED          = 20


# ── Record Layer ──────────────────────────────────────────────────────────────
# Every TLS message is wrapped in a 5-byte record header:
#   content_type (1) | version (2) | length (2) | payload

def send_record(sock: socket.socket, content_type: int, data: bytes):
    header = bytes([content_type]) + TLS_VERSION + struct.pack(">H", len(data))
    sock.sendall(header + data)


def recv_record(sock: socket.socket) -> tuple[int, bytes]:
    header = _recvall(sock, 5)
    content_type = header[0]
    length = struct.unpack(">H", header[3:5])[0]
    payload = _recvall(sock, length)
    return content_type, payload


def _recvall(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed unexpectedly")
        buf += chunk
    return buf


# ── Handshake Message Framing ─────────────────────────────────────────────────
# Handshake messages have their own inner header:
#   msg_type (1) | length (3) | body

def wrap_handshake(msg_type: int, body: bytes) -> bytes:
    return bytes([msg_type]) + _pack3(len(body)) + body


def parse_handshake(data: bytes) -> tuple[int, bytes, bytes]:
    """Returns (msg_type, body, remaining_bytes)."""
    msg_type = data[0]
    length   = _unpack3(data[1:4])
    body     = data[4 : 4 + length]
    rest     = data[4 + length :]
    return msg_type, body, rest


def _pack3(n: int) -> bytes:
    return bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])


def _unpack3(b: bytes) -> int:
    return (b[0] << 16) | (b[1] << 8) | b[2]


# ── PRF (Pseudo-Random Function) ──────────────────────────────────────────────
# TLS 1.2 PRF = P_SHA256 (RFC 5246 §5)
#
# P_hash(secret, seed) = HMAC(secret, A(1)+seed) ||
#                        HMAC(secret, A(2)+seed) || ...
# where A(0) = seed, A(i) = HMAC(secret, A(i-1))

def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    return _hmac.new(key, data, hashlib.sha256).digest()


def _p_sha256(secret: bytes, seed: bytes, length: int) -> bytes:
    """Expand `secret` and `seed` into `length` pseudorandom bytes."""
    out = b""
    A = seed                               # A(0)
    while len(out) < length:
        A = _hmac_sha256(secret, A)        # A(i) = HMAC(secret, A(i-1))
        out += _hmac_sha256(secret, A + seed)
    return out[:length]


def prf(secret: bytes, label: str, seed: bytes, length: int) -> bytes:
    """TLS 1.2 PRF(secret, label, seed) → `length` bytes."""
    return _p_sha256(secret, label.encode() + seed, length)


# ── Key Derivation ────────────────────────────────────────────────────────────
# RFC 5246 §6.3 — key_block layout for TLS_RSA_WITH_AES_128_CBC_SHA256:
#
#   key_block = PRF(master_secret, "key expansion",
#                   server_random + client_random)
#
#   client_write_MAC_key [32 bytes]
#   server_write_MAC_key [32 bytes]
#   client_write_key     [16 bytes]
#   server_write_key     [16 bytes]
#
# (No fixed IVs for TLS 1.2 CBC — explicit per-record IVs are used instead.)

def derive_keys(master_secret: bytes,
                server_random: bytes,
                client_random: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """
    Returns (client_mac_key, server_mac_key, client_enc_key, server_enc_key).
    """
    key_block = prf(
        master_secret, "key expansion",
        server_random + client_random,
        2 * MAC_LEN + 2 * KEY_LEN          # 96 bytes total
    )
    client_mac = key_block[0  : 32]
    server_mac = key_block[32 : 64]
    client_key = key_block[64 : 80]
    server_key = key_block[80 : 96]
    return client_mac, server_mac, client_key, server_key


# ── Symmetric Encryption (AES-128-CBC + HMAC-SHA256) ─────────────────────────
# TLS 1.2 CBC record layout (RFC 5246 §6.2.3.2):
#
#   [ explicit IV (16) | AES-CBC( plaintext | MAC | padding ) ]
#
# MAC covers: seq_num(8) | type(1) | version(2) | length(2) | plaintext

def _mac(mac_key: bytes, seq: int, ctype: int, data: bytes) -> bytes:
    header = struct.pack(">Q", seq) + bytes([ctype]) + TLS_VERSION + struct.pack(">H", len(data))
    return _hmac_sha256(mac_key, header + data)


def _pad(data: bytes) -> bytes:
    """PKCS#7 padding to AES block boundary."""
    pad_len = BLOCK_LEN - len(data) % BLOCK_LEN
    return data + bytes([pad_len] * pad_len)


def _unpad(data: bytes) -> bytes:
    return data[: -data[-1]]


def encrypt_record(enc_key: bytes, mac_key: bytes,
                   seq: int, ctype: int, plaintext: bytes) -> bytes:
    """
    Returns the encrypted payload to be placed inside a TLS record.
    Format: explicit_iv (16) || AES-CBC(plaintext || MAC || padding)
    """
    mac      = _mac(mac_key, seq, ctype, plaintext)
    padded   = _pad(plaintext + mac)
    iv       = os.urandom(BLOCK_LEN)           # fresh random IV every record
    cipher   = Cipher(algorithms.AES(enc_key), modes.CBC(iv), backend=default_backend())
    enc      = cipher.encryptor()
    ct       = enc.update(padded) + enc.finalize()
    return iv + ct


def decrypt_record(enc_key: bytes, mac_key: bytes,
                   seq: int, ctype: int, payload: bytes) -> bytes:
    """
    Decrypts and MAC-verifies an encrypted TLS record payload.
    Raises ValueError on MAC failure.
    """
    iv         = payload[:BLOCK_LEN]
    ct         = payload[BLOCK_LEN:]
    cipher     = Cipher(algorithms.AES(enc_key), modes.CBC(iv), backend=default_backend())
    dec        = cipher.decryptor()
    padded     = dec.update(ct) + dec.finalize()
    raw        = _unpad(padded)
    plaintext  = raw[: -MAC_LEN]
    recv_mac   = raw[-MAC_LEN:]
    expected   = _mac(mac_key, seq, ctype, plaintext)
    if not _hmac.compare_digest(recv_mac, expected):
        raise ValueError("MAC verification failed — message tampered or wrong key")
    return plaintext


# ── Finished Message ──────────────────────────────────────────────────────────
# verify_data = PRF(master_secret, label, SHA256(all_handshake_msgs), 12)

def finished_verify_data(master_secret: bytes, label: str, transcript_hash: bytes) -> bytes:
    return prf(master_secret, label, transcript_hash, 12)


# ── Transcript ────────────────────────────────────────────────────────────────
# Accumulates every handshake message (plaintext bytes, no record headers).
# The SHA-256 digest is what Finished signs over.

class Transcript:
    def __init__(self):
        self._buf = b""

    def add(self, msg: bytes):
        self._buf += msg

    def digest(self) -> bytes:
        return hashlib.sha256(self._buf).digest()


# ── RSA Helpers ───────────────────────────────────────────────────────────────

def generate_rsa_keypair():
    """Returns an RSA-2048 private key object."""
    return rsa.generate_private_key(65537, 2048, default_backend())


def rsa_encrypt(public_key, data: bytes) -> bytes:
    return public_key.encrypt(data, asym_padding.PKCS1v15())


def rsa_decrypt(private_key, data: bytes) -> bytes:
    return private_key.decrypt(data, asym_padding.PKCS1v15())


def export_pubkey(private_key) -> bytes:
    """DER-encode the public key for sending in Certificate."""
    return private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def import_pubkey(data: bytes):
    """Load a DER-encoded public key received in Certificate."""
    return serialization.load_der_public_key(data, backend=default_backend())
