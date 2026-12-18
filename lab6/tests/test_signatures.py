import math
import random
import unittest

import signatures as sig
from number_theory import P_2048


class TestRsa(unittest.TestCase):
    def test_small_example(self):
        # p = 61, q = 53, e = 17, d = 2753: the signature of h = 65 is 65^2753 mod 3233 = 588.
        keys = sig.RsaKeys(61, 53, 3233, 3120, 17, 2753)
        s = sig.rsa_sign(65, keys)
        self.assertEqual(s, pow(65, 2753, 3233))
        self.assertTrue(sig.rsa_verify(65, s, 3233, 17))
        self.assertFalse(sig.rsa_verify(66, s, 3233, 17))

    def test_3072_bit_keys(self):
        keys = sig.rsa_keys(rng=random.Random(2))
        self.assertEqual(keys.n.bit_length(), 3072)
        self.assertEqual(keys.p.bit_length(), 1536)
        self.assertEqual(keys.e * keys.d % keys.phi, 1)
        h = random.Random(3).getrandbits(512)
        s = sig.rsa_sign(h, keys)
        self.assertTrue(sig.rsa_verify(h, s, keys.n, keys.e))
        self.assertFalse(sig.rsa_verify(h + 1, s, keys.n, keys.e))
        self.assertFalse(sig.rsa_verify(h, s + 1, keys.n, keys.e))

    def test_hash_must_be_below_n(self):
        keys = sig.RsaKeys(61, 53, 3233, 3120, 17, 2753)
        with self.assertRaises(ValueError):
            sig.rsa_sign(3233, keys)


class TestElGamal(unittest.TestCase):
    def test_small_example_by_hand(self):
        # p = 23, g = 5, x = 6: y = 8. h = 10, k = 3 (gcd(3, 22) = 1): r = 5^3 mod 23 = 10,
        # k^-1 mod 22 = 15, s = (10 - 6*10) * 15 mod 22 = 20.
        keys = sig.ElGamalKeys(23, 5, 6, 8)
        signature = sig.elgamal_sign(10, keys, k=3)
        self.assertEqual((signature.r, signature.k_inverse, signature.s), (10, 15, 20))
        valid, left, right = sig.elgamal_verify(10, 10, 20, 23, 5, 8)
        self.assertTrue(valid)
        self.assertEqual(left, right)
        self.assertFalse(sig.elgamal_verify(11, 10, 20, 23, 5, 8)[0])

    def test_lab_group(self):
        rng = random.Random(4)
        keys = sig.elgamal_keys(rng=rng)
        self.assertEqual(keys.p, P_2048)
        h = rng.getrandbits(320)
        signature = sig.elgamal_sign(h, keys, rng=rng)
        self.assertEqual(math.gcd(signature.k, P_2048 - 1), 1)
        self.assertEqual(signature.k * signature.k_inverse % (P_2048 - 1), 1)
        self.assertTrue(sig.elgamal_verify(h, signature.r, signature.s, keys.p, keys.g, keys.y)[0])
        self.assertFalse(sig.elgamal_verify(h ^ 1, signature.r, signature.s, keys.p, keys.g, keys.y)[0])
        other = sig.elgamal_keys(rng=rng)
        self.assertFalse(sig.elgamal_verify(h, signature.r, signature.s, keys.p, keys.g, other.y)[0])

    def test_k_is_coprime_with_p_minus_1(self):
        rng = random.Random(5)
        for _ in range(20):
            self.assertEqual(math.gcd(sig.random_k(P_2048, rng), P_2048 - 1), 1)

    def test_out_of_range_values_are_rejected(self):
        self.assertFalse(sig.elgamal_verify(10, 0, 20, 23, 5, 8)[0])
        self.assertFalse(sig.elgamal_verify(10, 23, 20, 23, 5, 8)[0])
        self.assertFalse(sig.elgamal_verify(10, 10, 22, 23, 5, 8)[0])


if __name__ == "__main__":
    unittest.main()
