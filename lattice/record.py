"""Record layer: ChaCha20 (RFC 8439) + HMAC-SHA256 encrypt-then-MAC.

WARNING: EDUCATIONAL TOY. Part of the Lattice Handshake toy; never
use to protect real data. ChaCha20 here is the real RFC 8439 stream
cipher (verified against its test vector); the record construction is
a simple educational encrypt-then-MAC design, not TLS record format.

Construction:
  seal_record(key, iv, seq, plaintext, aad=b"") -> ciphertext || tag
  open_record(key, iv, seq, record, aad=b"")    -> plaintext
  - `key` is a per-direction 32-byte record key from the key schedule;
    separate encryption and MAC subkeys are derived from it with
    HMAC-SHA256 domain-separation labels.
  - The ChaCha20 nonce is iv XOR seq (seq as a 96-bit big-endian
    integer), TLS-1.3 style; the block counter starts at 0.
  - tag = HMAC-SHA256(mac_key, iv || aad || seq(8-byte BE) ||
    ciphertext), so a wrong IV or sequence number also fails,
    32 bytes, verified with hmac.compare_digest before decrypting.
  Sequence numbers must never repeat under the same key/iv.
"""

import hashlib
import hmac
import struct

KEY_BYTES = 32
NONCE_BYTES = 12
TAG_BYTES = 32
_CONSTANTS = b"expand 32-byte k"


def _rotl32(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


def _quarter_round(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 7)


def chacha20_block(key: bytes, nonce: bytes, counter: int) -> bytes:
    """One 64-byte ChaCha20 keystream block (RFC 8439 section 2.3)."""
    if len(key) != KEY_BYTES or len(nonce) != NONCE_BYTES:
        raise ValueError("ChaCha20 needs a 32-byte key and 12-byte nonce")
    words = list(struct.unpack("<4I", _CONSTANTS))
    words += struct.unpack("<8I", key)
    words.append(counter & 0xFFFFFFFF)
    words += struct.unpack("<3I", nonce)
    state = list(words)
    for _ in range(10):  # 20 rounds = 10 double rounds
        _quarter_round(state, 0, 4, 8, 12)
        _quarter_round(state, 1, 5, 9, 13)
        _quarter_round(state, 2, 6, 10, 14)
        _quarter_round(state, 3, 7, 11, 15)
        _quarter_round(state, 0, 5, 10, 15)
        _quarter_round(state, 1, 6, 11, 12)
        _quarter_round(state, 2, 7, 8, 13)
        _quarter_round(state, 3, 4, 9, 14)
    out = [(s + w) & 0xFFFFFFFF for s, w in zip(state, words)]
    return struct.pack("<16I", *out)


def chacha20_xor(key: bytes, nonce: bytes, counter: int,
                 data: bytes) -> bytes:
    """XOR `data` with the ChaCha20 keystream starting at `counter`."""
    result = bytearray()
    for offset in range(0, len(data), 64):
        block = chacha20_block(key, nonce, counter)
        counter += 1
        chunk = data[offset:offset + 64]
        result.extend(x ^ y for x, y in zip(chunk, block))
    return bytes(result)


def _subkeys(key: bytes):
    if len(key) != KEY_BYTES:
        raise ValueError(f"record key must be {KEY_BYTES} bytes")
    enc_key = hmac.new(key, b"lattice-handshake v1 record enc",
                       hashlib.sha256).digest()
    mac_key = hmac.new(key, b"lattice-handshake v1 record mac",
                       hashlib.sha256).digest()
    return enc_key, mac_key


def _nonce(iv: bytes, seq: int) -> bytes:
    if len(iv) != NONCE_BYTES:
        raise ValueError(f"record IV must be {NONCE_BYTES} bytes")
    if not 0 <= seq < 2 ** 64:
        raise ValueError("sequence number out of range")
    return (int.from_bytes(iv, "big") ^ seq).to_bytes(NONCE_BYTES, "big")


def seal_record(key: bytes, iv: bytes, seq: int, plaintext: bytes,
                aad: bytes = b"") -> bytes:
    """Encrypt-then-MAC one record; returns ciphertext || tag(32)."""
    enc_key, mac_key = _subkeys(key)
    ciphertext = chacha20_xor(enc_key, _nonce(iv, seq), 0, plaintext)
    tag = hmac.new(mac_key,
                   iv + aad + seq.to_bytes(8, "big") + ciphertext,
                   hashlib.sha256).digest()
    return ciphertext + tag


def open_record(key: bytes, iv: bytes, seq: int, record: bytes,
                aad: bytes = b"") -> bytes:
    """Verify and decrypt one record. Raises ValueError on any
    tampering (ciphertext, tag, aad, or sequence mismatch)."""
    if len(record) < TAG_BYTES:
        raise ValueError("record shorter than its tag")
    ciphertext, tag = record[:-TAG_BYTES], record[-TAG_BYTES:]
    enc_key, mac_key = _subkeys(key)
    expected = hmac.new(mac_key,
                        iv + aad + seq.to_bytes(8, "big") + ciphertext,
                        hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("record authentication failed")
    return chacha20_xor(enc_key, _nonce(iv, seq), 0, ciphertext)


# Short aliases used by lattice.handshake (contract interface).
seal = seal_record
open = open_record
