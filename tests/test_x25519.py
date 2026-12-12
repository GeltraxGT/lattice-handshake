"""Tests for pure-Python X25519 (RFC 7748).

WARNING: EDUCATIONAL TOY context -- this implementation is not
constant-time and must not protect real data. The vectors below are
the real RFC 7748 section 6.1 values.
"""

import unittest

from lattice import x25519

# RFC 7748, section 6.1 (Curve25519 Diffie-Hellman example).
ALICE_PRIV = bytes.fromhex(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
ALICE_PUB = bytes.fromhex(
    "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
BOB_PRIV = bytes.fromhex(
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
BOB_PUB = bytes.fromhex(
    "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
SHARED = bytes.fromhex(
    "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")


class TestRfc7748Vectors(unittest.TestCase):
    def test_alice_public_key(self):
        self.assertEqual(x25519.public_key(ALICE_PRIV), ALICE_PUB)

    def test_bob_public_key(self):
        self.assertEqual(x25519.public_key(BOB_PRIV), BOB_PUB)

    def test_shared_secret_both_directions(self):
        self.assertEqual(x25519.shared_secret(ALICE_PRIV, BOB_PUB), SHARED)
        self.assertEqual(x25519.shared_secret(BOB_PRIV, ALICE_PUB), SHARED)


class TestKeyAgreement(unittest.TestCase):
    def test_generated_keypairs_agree(self):
        for _ in range(5):
            a_priv, a_pub = x25519.generate_keypair()
            b_priv, b_pub = x25519.generate_keypair()
            self.assertEqual(len(a_priv), 32)
            self.assertEqual(len(a_pub), 32)
            self.assertEqual(x25519.shared_secret(a_priv, b_pub),
                             x25519.shared_secret(b_priv, a_pub))

    def test_all_zero_peer_public_rejected(self):
        priv, _pub = x25519.generate_keypair()
        with self.assertRaises(ValueError):
            x25519.shared_secret(priv, b"\x00" * 32)

    def test_small_order_peer_public_rejected(self):
        # u = 1 is a small-order point; the result must be all-zero
        # and therefore rejected by the contributory check.
        priv, _pub = x25519.generate_keypair()
        with self.assertRaises(ValueError):
            x25519.shared_secret(priv, (1).to_bytes(32, "little"))

    def test_bad_lengths_rejected(self):
        priv, pub = x25519.generate_keypair()
        with self.assertRaises(ValueError):
            x25519.shared_secret(priv[:-1], pub)
        with self.assertRaises(ValueError):
            x25519.shared_secret(priv, pub + b"\x00")


if __name__ == "__main__":
    unittest.main()
