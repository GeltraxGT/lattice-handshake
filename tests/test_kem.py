"""Tests for the Module-LWE toy KEM.

WARNING: EDUCATIONAL TOY parameters -- insecure by design, never use
for real data. These tests check correctness of the toy construction,
not security.
"""

import random
import unittest

from lattice import kem


class TestSizes(unittest.TestCase):
    def test_size_constants_computed_from_params(self):
        # Recompute independently from n, q, k and the contract layout.
        poly = kem.N * 12 // 8
        self.assertEqual(kem.POLY_BYTES, poly)
        self.assertEqual(kem.PK_BYTES, 32 + kem.K * poly)          # seed||t
        self.assertEqual(kem.CT_BYTES, (kem.K + 1) * poly)         # u||v
        self.assertEqual(kem.SK_BYTES,
                         kem.K * poly + kem.PK_BYTES + 32)         # s||pk||H(pk)
        self.assertEqual(kem.SS_BYTES, 32)
        # Concrete values at the contract parameters (n=64, k=2).
        self.assertEqual((kem.PK_BYTES, kem.CT_BYTES, kem.SK_BYTES),
                         (224, 288, 448))

    def test_params(self):
        self.assertEqual((kem.N, kem.Q, kem.K, kem.ETA), (64, 3329, 2, 2))
        self.assertEqual(kem.PARAMS["pk_bytes"], kem.PK_BYTES)
        self.assertEqual(kem.PARAMS["ct_bytes"], kem.CT_BYTES)
        self.assertEqual(kem.PARAMS["sk_bytes"], kem.SK_BYTES)

    def test_actual_lengths(self):
        pk, sk = kem.keygen()
        ct, ss = kem.encaps(pk)
        self.assertEqual(len(pk), kem.PK_BYTES)
        self.assertEqual(len(sk), kem.SK_BYTES)
        self.assertEqual(len(ct), kem.CT_BYTES)
        self.assertEqual(len(ss), kem.SS_BYTES)
        self.assertEqual(len(kem.decaps(sk, ct)), kem.SS_BYTES)
        # sk embeds pk verbatim: pack(s) || pk || H(pk)
        self.assertEqual(sk[kem.K * kem.POLY_BYTES:
                            kem.K * kem.POLY_BYTES + kem.PK_BYTES], pk)


class TestPacking(unittest.TestCase):
    def test_pack_unpack_round_trip(self):
        rng = random.Random(1234)
        for _ in range(200):
            poly = [rng.randrange(kem.Q) for _ in range(kem.N)]
            packed = kem.pack_poly(poly)
            self.assertEqual(len(packed), kem.POLY_BYTES)
            self.assertEqual(kem.unpack_poly(packed), poly)

    def test_pack_extremes(self):
        for poly in ([0] * kem.N, [kem.Q - 1] * kem.N,
                     [4095] * kem.N):
            self.assertEqual(kem.unpack_poly(kem.pack_poly(poly)), poly)

    def test_pack_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            kem.pack_poly([0] * (kem.N - 1))
        with self.assertRaises(ValueError):
            kem.pack_poly([4096] + [0] * (kem.N - 1))
        with self.assertRaises(ValueError):
            kem.unpack_poly(b"\x00" * (kem.POLY_BYTES - 1))


class TestKemRoundTrip(unittest.TestCase):
    def test_round_trip_many_trials(self):
        for _ in range(25):
            pk, sk = kem.keygen()
            ct, ss_enc = kem.encaps(pk)
            self.assertEqual(kem.decaps(sk, ct), ss_enc)

    def test_deterministic_coins(self):
        pk1, sk1 = kem.keygen(coins=b"\x01" * 32)
        pk2, sk2 = kem.keygen(coins=b"\x01" * 32)
        self.assertEqual((pk1, sk1), (pk2, sk2))
        ct1, ss1 = kem.encaps(pk1, coins=b"\x02" * 32)
        ct2, ss2 = kem.encaps(pk1, coins=b"\x02" * 32)
        self.assertEqual((ct1, ss1), (ct2, ss2))
        self.assertEqual(kem.decaps(sk1, ct1), ss1)
        # Different coins -> different keys / ciphertexts.
        pk3, _ = kem.keygen(coins=b"\x03" * 32)
        self.assertNotEqual(pk1, pk3)
        ct3, _ = kem.encaps(pk1, coins=b"\x04" * 32)
        self.assertNotEqual(ct1, ct3)

    def test_wrong_key_gives_different_secret(self):
        pk, _sk = kem.keygen()
        _pk2, sk2 = kem.keygen()
        ct, ss_enc = kem.encaps(pk)
        self.assertNotEqual(kem.decaps(sk2, ct), ss_enc)

    def test_tampered_ciphertext_gives_different_secret(self):
        # Implicit-rejection flavour: no error, just an unrelated secret.
        pk, sk = kem.keygen()
        ct, ss_enc = kem.encaps(pk)
        tampered = bytes([ct[0] ^ 0x01]) + ct[1:]
        self.assertNotEqual(kem.decaps(sk, tampered), ss_enc)

    def test_bad_lengths_rejected(self):
        pk, sk = kem.keygen()
        ct, _ = kem.encaps(pk)
        with self.assertRaises(ValueError):
            kem.keygen(coins=b"\x00" * 31)
        with self.assertRaises(ValueError):
            kem.encaps(pk[:-1])
        with self.assertRaises(ValueError):
            kem.encaps(pk, coins=b"\x00" * 31)
        with self.assertRaises(ValueError):
            kem.decaps(sk[:-1], ct)
        with self.assertRaises(ValueError):
            kem.decaps(sk, ct[:-1])


class TestFailureRate(unittest.TestCase):
    def test_decapsulation_failure_rate_bound(self):
        """500 fresh keygen+encaps+decaps trials; failures must stay
        below the stated bound of 2 (0.4%).

        Measured during development: 0 failures / 500 trials.
        Analytic estimate: decode noise per coefficient has sd ~16
        against a half-spacing of ~104 (~6.5 sigma), so the true
        failure probability is far below this bound -- the bound is a
        regression tripwire, not a tight estimate, and zero failures
        is never claimed as a guarantee.
        """
        trials = 500
        failures = 0
        for _ in range(trials):
            pk, sk = kem.keygen()
            ct, ss_enc = kem.encaps(pk)
            if kem.decaps(sk, ct) != ss_enc:
                failures += 1
        self.assertLessEqual(
            failures, 2,
            f"{failures}/{trials} decapsulation failures exceeds bound")


if __name__ == "__main__":
    unittest.main()
