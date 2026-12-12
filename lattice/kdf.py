"""HKDF-SHA256 (RFC 5869) and the transcript-bound key schedule.

WARNING: EDUCATIONAL TOY. Part of the Lattice Handshake toy; the HKDF
construction is the real RFC 5869 one (verified against its test
vectors), but the overall protocol uses toy parameters and must never
protect real data.
"""

import hashlib
import hmac

HASH_BYTES = 32  # SHA-256 output
_LABEL_PREFIX = b"lattice-handshake v1 "


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """HKDF-Extract(salt, IKM) = HMAC-SHA256(salt, IKM).

    A missing/empty salt becomes HashLen zeros, per RFC 5869.
    """
    if not salt:
        salt = b"\x00" * HASH_BYTES
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """HKDF-Expand(PRK, info, L) per RFC 5869 (L <= 255 * HashLen)."""
    if length < 0 or length > 255 * HASH_BYTES:
        raise ValueError("HKDF output length out of range")
    okm = b""
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def hkdf(ikm: bytes, salt: bytes = b"", info: bytes = b"",
         length: int = HASH_BYTES) -> bytes:
    """Full HKDF-SHA256: extract then expand."""
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def _derive(prk: bytes, label: bytes, transcript_hash: bytes,
            length: int) -> bytes:
    """Expand with info = label || transcript_hash, so every derived
    key is bound to the exact handshake transcript."""
    return hkdf_expand(prk, _LABEL_PREFIX + label + transcript_hash, length)


def key_schedule(hybrid_secret: bytes, transcript_hash: bytes) -> dict:
    """Derive per-direction record and Finished keys.

    hybrid_secret is X25519_secret || KEM_secret (contract order).
    The transcript hash is the HKDF salt AND is included in every
    expand info string, so any tampering with the offered
    version/group lists or key shares changes every derived key and
    breaks Finished verification.

    Returns a dict with 32-byte keys and 12-byte IVs:
      client_record_key, client_record_iv,
      server_record_key, server_record_iv,
      client_finished_key, server_finished_key
    """
    if len(transcript_hash) != HASH_BYTES:
        raise ValueError("transcript hash must be a SHA-256 digest")
    prk = hkdf_extract(transcript_hash, hybrid_secret)
    return {
        "client_record_key": _derive(prk, b"c record key",
                                     transcript_hash, 32),
        "client_record_iv": _derive(prk, b"c record iv",
                                    transcript_hash, 12),
        "server_record_key": _derive(prk, b"s record key",
                                     transcript_hash, 32),
        "server_record_iv": _derive(prk, b"s record iv",
                                    transcript_hash, 12),
        "client_finished_key": _derive(prk, b"c finished key",
                                       transcript_hash, 32),
        "server_finished_key": _derive(prk, b"s finished key",
                                       transcript_hash, 32),
    }
