"""Tests for HKDF-SHA256 (RFC 5869), the key schedule, ChaCha20
(RFC 8439) and the encrypt-then-MAC record layer.

WARNING: EDUCATIONAL TOY -- never use to protect real data. The HKDF
and ChaCha20 vectors are the real RFC values.
"""

import os
import unittest

from lattice import kdf, record


class TestHkdfRfc5869(unittest.TestCase):
    def test_case_1(self):
        # RFC 5869 Appendix A.1: basic test case with SHA-256.
        ikm = b"\x0b" * 22
        salt = bytes(range(0x00, 0x0D))
        info = bytes(range(0xF0, 0xFA))
        prk = kdf.hkdf_extract(salt, ikm)
        self.assertEqual(
            prk.hex(),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        okm = kdf.hkdf_expand(prk, info, 42)
        self.assertEqual(
            okm.hex(),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865")
        self.assertEqual(kdf.hkdf(ikm, salt=salt, info=info, length=42), okm)

    def test_empty_salt_and_info(self):
        out = kdf.hkdf(b"\x0b" * 22, length=32)
        self.assertEqual(len(out), 32)
        # Empty salt is defined as HashLen zeros (RFC 5869 section 2.2).
        self.assertEqual(kdf.hkdf_extract(b"", b"ikm"),
                         kdf.hkdf_extract(b"\x00" * 32, b"ikm"))

    def test_expand_length_bounds(self):
        prk = kdf.hkdf_extract(b"salt", b"ikm")
        self.assertEqual(kdf.hkdf_expand(prk, b"info", 0), b"")
        self.assertEqual(len(kdf.hkdf_expand(prk, b"info", 255 * 32)),
                         255 * 32)
        with self.assertRaises(ValueError):
            kdf.hkdf_expand(prk, b"info", 255 * 32 + 1)

    def test_info_separation(self):
        self.assertNotEqual(kdf.hkdf(b"ikm", info=b"a"),
                            kdf.hkdf(b"ikm", info=b"b"))


class TestKeySchedule(unittest.TestCase):
    def test_shape_and_determinism(self):
        hybrid = os.urandom(64)          # X25519 secret || KEM secret
        transcript = os.urandom(32)
        keys = kdf.key_schedule(hybrid, transcript)
        self.assertEqual(
            set(keys),
            {"client_record_key", "client_record_iv",
             "server_record_key", "server_record_iv",
             "client_finished_key", "server_finished_key"})
        for name, value in keys.items():
            self.assertEqual(len(value), 12 if name.endswith("_iv") else 32)
        self.assertEqual(kdf.key_schedule(hybrid, transcript), keys)
        # All derived values are distinct (label separation).
        self.assertEqual(len(set(keys.values())), len(keys))

    def test_transcript_binding(self):
        hybrid = os.urandom(64)
        keys_a = kdf.key_schedule(hybrid, b"\x00" * 32)
        keys_b = kdf.key_schedule(hybrid, b"\x01" * 32)
        for name in keys_a:
            self.assertNotEqual(keys_a[name], keys_b[name])

    def test_bad_transcript_length(self):
        with self.assertRaises(ValueError):
            kdf.key_schedule(b"\x00" * 64, b"\x00" * 31)


class TestChaCha20Rfc8439(unittest.TestCase):
    def test_encryption_vector_2_4_2(self):
        # RFC 8439 section 2.4.2.
        key = bytes(range(32))
        nonce = bytes.fromhex("000000000000004a00000000")
        plaintext = (b"Ladies and Gentlemen of the class of '99: If I "
                     b"could offer you only one tip for the future, "
                     b"sunscreen would be it.")
        ciphertext = record.chacha20_xor(key, nonce, 1, plaintext)
        self.assertEqual(len(ciphertext), 114)
        self.assertEqual(
            ciphertext[:48].hex(),
            "6e2e359a2568f98041ba0728dd0d6981"
            "e97e7aec1d4360c20a27afccfd9fae0b"
            "f91b65c5524733ab8f593dabcd62b357")
        self.assertEqual(ciphertext[-16:].hex(),
                         "0bbf74a35be6b40b8eedf2785e42874d")
        # Stream cipher: applying it again decrypts.
        self.assertEqual(record.chacha20_xor(key, nonce, 1, ciphertext),
                         plaintext)

    def test_block_vector_2_3_2_prefix(self):
        # RFC 8439 section 2.3.2 block function (nonce differs from
        # 2.4.2: 000000090000004a00000000, counter 1).
        block = record.chacha20_block(
            bytes(range(32)),
            bytes.fromhex("000000090000004a00000000"), 1)
        self.assertEqual(len(block), 64)
        self.assertEqual(block[:16].hex(), "10f1e7e4d13b5915500fdd1fa32071c4")
        self.assertEqual(block[-16:].hex(), "b5129cd1de164eb9cbd083e8a2503c4e")

    def test_bad_key_nonce_lengths(self):
        with self.assertRaises(ValueError):
            record.chacha20_block(b"\x00" * 31, b"\x00" * 12, 0)
        with self.assertRaises(ValueError):
            record.chacha20_block(b"\x00" * 32, b"\x00" * 11, 0)


class TestRecordLayer(unittest.TestCase):
    def setUp(self):
        self.key = os.urandom(32)
        self.iv = os.urandom(12)

    def test_round_trip(self):
        for seq, msg in [(0, b""), (1, b"hello lattice"),
                         (2, os.urandom(1000)), (2 ** 40, b"big seq")]:
            sealed = record.seal_record(self.key, self.iv, seq, msg)
            self.assertEqual(len(sealed), len(msg) + record.TAG_BYTES)
            self.assertEqual(
                record.open_record(self.key, self.iv, seq, sealed), msg)

    def test_aad_round_trip_and_binding(self):
        sealed = record.seal_record(self.key, self.iv, 0, b"data",
                                    aad=b"header")
        self.assertEqual(
            record.open_record(self.key, self.iv, 0, sealed, aad=b"header"),
            b"data")
        with self.assertRaises(ValueError):
            record.open_record(self.key, self.iv, 0, sealed, aad=b"other")
        with self.assertRaises(ValueError):
            record.open_record(self.key, self.iv, 0, sealed)

    def test_tamper_rejection(self):
        sealed = record.seal_record(self.key, self.iv, 3, b"secret-ish")
        # Flip a ciphertext bit.
        with self.assertRaises(ValueError):
            record.open_record(self.key, self.iv, 3,
                               bytes([sealed[0] ^ 1]) + sealed[1:])
        # Flip a tag bit.
        with self.assertRaises(ValueError):
            record.open_record(self.key, self.iv, 3,
                               sealed[:-1] + bytes([sealed[-1] ^ 1]))
        # Wrong sequence number (replay/reorder).
        with self.assertRaises(ValueError):
            record.open_record(self.key, self.iv, 4, sealed)
        # Wrong key / IV.
        with self.assertRaises(ValueError):
            record.open_record(os.urandom(32), self.iv, 3, sealed)
        with self.assertRaises(ValueError):
            record.open_record(self.key, os.urandom(12), 3, sealed)
        # Truncated record.
        with self.assertRaises(ValueError):
            record.open_record(self.key, self.iv, 3, sealed[:16])

    def test_sequence_changes_ciphertext(self):
        a = record.seal_record(self.key, self.iv, 0, b"same plaintext")
        b = record.seal_record(self.key, self.iv, 1, b"same plaintext")
        self.assertNotEqual(a, b)


if __name__ == "__main__":
    unittest.main()
