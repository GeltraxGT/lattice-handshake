"""Pure-Python X25519 (RFC 7748) -- classical half of the hybrid.

WARNING: EDUCATIONAL TOY CONTEXT. This is a textbook Montgomery-ladder
implementation for the Lattice Handshake toy: it is NOT constant-time
and must not be used to protect real data. The algorithm itself is the
real RFC 7748 X25519 (verified against the RFC test vectors in tests).
"""

import os

_P = 2 ** 255 - 19          # Curve25519 field prime
_A24 = 121665               # (486662 - 2) / 4, per RFC 7748
KEY_BYTES = 32
_BASE_POINT = (9).to_bytes(KEY_BYTES, "little")


def _clamp(scalar: bytes) -> int:
    """RFC 7748 scalar clamping, returning the clamped integer."""
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return int.from_bytes(k, "little")


def _decode_u(u_bytes: bytes) -> int:
    """Decode a u-coordinate: little-endian, top bit masked (RFC 7748)."""
    u = bytearray(u_bytes)
    u[31] &= 127
    return int.from_bytes(u, "little") % _P


def x25519(scalar: bytes, u_bytes: bytes) -> bytes:
    """Raw RFC 7748 X25519(scalar, u). No contributory check here;
    use shared_secret() for key agreement."""
    if len(scalar) != KEY_BYTES or len(u_bytes) != KEY_BYTES:
        raise ValueError(f"X25519 inputs must be {KEY_BYTES} bytes")
    k = _clamp(scalar)
    x1 = _decode_u(u_bytes)
    x2, z2 = 1, 0
    x3, z3 = x1, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = k_t
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    result = x2 * pow(z2, _P - 2, _P) % _P
    return result.to_bytes(KEY_BYTES, "little")


def generate_keypair():
    """Return (private_key, public_key), each 32 bytes.

    The private key is 32 fresh random bytes; clamping happens inside
    every scalar multiplication, per RFC 7748.
    """
    private = os.urandom(KEY_BYTES)
    return private, x25519(private, _BASE_POINT)


def public_key(private: bytes) -> bytes:
    """Derive the public key for a 32-byte private key."""
    return x25519(private, _BASE_POINT)


def shared_secret(private: bytes, peer_public: bytes) -> bytes:
    """X25519 key agreement with the contributory-behaviour check:
    an all-zero result (small-order peer point) raises ValueError."""
    secret = x25519(private, peer_public)
    if secret == b"\x00" * KEY_BYTES:
        raise ValueError("X25519 shared secret is all zero "
                         "(non-contributory peer public key)")
    return secret
