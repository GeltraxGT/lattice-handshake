"""TEST STUB crypto -- NOT the real Slice A implementation.

WARNING: EDUCATIONAL TOY, and this stub is weaker still. It exists only
so the Slice B protocol tests can run standalone while Slice A
(lattice/kem.py, lattice/x25519.py, lattice/kdf.py, lattice/record.py)
is built in parallel. It faithfully mimics the *shape* of the real
interface -- same function signatures, same byte sizes derived from the
contract parameters, deterministic given coins -- but provides NO
security: anyone holding the stub KEM public key can decapsulate, and
the "X25519" here is textbook finite-field DH. Never import this from
production code. The coordinator re-verifies the protocol against the
real crypto at integration.
"""

import hashlib
import hmac
import os

from lattice.handshake import Crypto

# Sizes derived from the contract parameters exactly as the real KEM
# computes them: n=64 coefficients, k=2, 12 bits per coefficient.
_N = 64
_K = 2
_POLY_BYTES = _N * 12 // 8  # 96


class _StubKem:
    PK_BYTES = 32 + _K * _POLY_BYTES  # seed || pack(t)        = 224
    CT_BYTES = (_K + 1) * _POLY_BYTES  # pack(u) || pack(v)    = 288
    SS_BYTES = 32
    SK_BYTES = _K * _POLY_BYTES + PK_BYTES + 32  # pack(s)||pk||H(pk)

    @staticmethod
    def _shake(data, length):
        return hashlib.shake_256(data).digest(length)

    def keygen(self, coins=None):
        seed = coins if coins is not None else os.urandom(32)
        pk = self._shake(b"stub-kem-pk" + seed, self.PK_BYTES)
        sk = (self._shake(b"stub-kem-s" + seed, _K * _POLY_BYTES)
              + pk + hashlib.sha3_256(pk).digest())
        assert len(sk) == self.SK_BYTES
        return pk, sk

    def encaps(self, pk, coins=None):
        if len(pk) != self.PK_BYTES:
            raise ValueError("bad stub pk length")
        m = coins if coins is not None else os.urandom(32)
        # ct hides m under a keystream derived from H(pk): shape-faithful
        # but trivially decapsulable by anyone with pk. Stub only.
        pad = self._shake(b"stub-kem-pad" + hashlib.sha3_256(pk).digest(),
                          self.CT_BYTES)
        plain = m + bytes(self.CT_BYTES - len(m))
        ct = bytes(a ^ b for a, b in zip(plain, pad))
        ss = hashlib.sha3_256(m + hashlib.sha3_256(ct).digest()).digest()
        return ct, ss

    def decaps(self, sk, ct):
        if len(sk) != self.SK_BYTES or len(ct) != self.CT_BYTES:
            raise ValueError("bad stub sk/ct length")
        pk = sk[_K * _POLY_BYTES:_K * _POLY_BYTES + self.PK_BYTES]
        pad = self._shake(b"stub-kem-pad" + hashlib.sha3_256(pk).digest(),
                          self.CT_BYTES)
        m = bytes(a ^ b for a, b in zip(ct, pad))[:32]
        return hashlib.sha3_256(m + hashlib.sha3_256(ct).digest()).digest()


class _StubX25519:
    """Textbook DH mod 2**255-19. NOT X25519; shape-faithful stub only."""

    _P = 2 ** 255 - 19
    _G = 2

    def generate_keypair(self):
        priv = os.urandom(32)
        pub = pow(self._G, int.from_bytes(priv, "big"), self._P)
        return priv, pub.to_bytes(32, "big")

    def shared_secret(self, priv, pub):
        if len(pub) != 32:
            raise ValueError("bad stub pub length")
        shared = pow(int.from_bytes(pub, "big"),
                     int.from_bytes(priv, "big"), self._P)
        return hashlib.sha256(b"stub-x25519" + shared.to_bytes(32, "big")).digest()


def _stub_hkdf(ikm, salt, info, length):
    """Real HKDF-SHA256 (RFC 5869) -- simple enough to implement
    faithfully in the stub so protocol tests exercise a true KDF.
    Slice A's lattice/kdf.py is the production implementation."""
    if salt is None:
        salt = bytes(32)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        okm += block
        counter += 1
    return bytes(okm[:length])


class _StubRecord:
    """Encrypt-then-MAC shape: SHAKE keystream XOR + truncated HMAC tag,
    nonce = iv XOR sequence number. NOT ChaCha20; stub only."""

    TAG_BYTES = 16

    @staticmethod
    def _nonce(iv, seq):
        return bytes(a ^ b for a, b in
                     zip(iv, seq.to_bytes(len(iv), "big")))

    def seal(self, key, iv, seq, plaintext):
        nonce = self._nonce(iv, seq)
        stream = hashlib.shake_256(key + nonce).digest(len(plaintext))
        ct = bytes(a ^ b for a, b in zip(plaintext, stream))
        tag = hmac.new(key, b"stub-record" + nonce + ct,
                       hashlib.sha256).digest()[:self.TAG_BYTES]
        return ct + tag

    def open(self, key, iv, seq, data):
        if len(data) < self.TAG_BYTES:
            raise ValueError("record too short")
        ct, tag = data[:-self.TAG_BYTES], data[-self.TAG_BYTES:]
        nonce = self._nonce(iv, seq)
        expected = hmac.new(key, b"stub-record" + nonce + ct,
                            hashlib.sha256).digest()[:self.TAG_BYTES]
        if not hmac.compare_digest(tag, expected):
            raise ValueError("record authentication failed")
        stream = hashlib.shake_256(key + nonce).digest(len(ct))
        return bytes(a ^ b for a, b in zip(ct, stream))


def stub_crypto():
    """A handshake.Crypto bundle backed by the stubs above."""
    return Crypto(kem=_StubKem(), x25519=_StubX25519(),
                  hkdf=_stub_hkdf, record=_StubRecord())
