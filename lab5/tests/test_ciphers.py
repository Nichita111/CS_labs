import hashlib
import random
import shutil
import unittest

import diffie_hellman
import elgamal
import rsa
from number_theory import P_2048, number_to_text, text_to_number

M = text_to_number("Rusnac Nichita")


class TestRsa(unittest.TestCase):
    def test_textbook_example(self):
        # p = 61, q = 53: n = 3233, phi = 3120, e = 17, d = 2753 (Wikipedia's example).
        n, e, d = 3233, 17, 2753
        self.assertEqual(pow(e, -1, 60 * 52), d)
        self.assertEqual(rsa.encrypt(65, n, e), 2790)
        self.assertEqual(rsa.decrypt(2790, n, d), 65)

    def test_keys_have_2048_bits_and_work(self):
        keys = rsa.generate_keys(rng=random.Random(19))
        self.assertEqual(keys.n.bit_length(), 2048)
        self.assertEqual(keys.n, keys.p * keys.q)
        self.assertNotEqual(keys.p, keys.q)
        self.assertEqual(keys.e, 65537)
        self.assertEqual(keys.e * keys.d % keys.phi, 1)
        c = rsa.encrypt(M, keys.n, keys.e)
        self.assertNotEqual(c, M)
        self.assertEqual(number_to_text(rsa.decrypt(c, keys.n, keys.d)), "Rusnac Nichita")

    def test_message_must_be_below_n(self):
        with self.assertRaises(ValueError):
            rsa.encrypt(3233, 3233, 17)


class TestElGamal(unittest.TestCase):
    def test_small_group(self):
        # p = 23, g = 5 (a generator), x = 6: y = 5^6 mod 23 = 8.
        keys = elgamal.ElGamalKeys(23, 5, 6, pow(5, 6, 23))
        self.assertEqual(keys.y, 8)
        for m in range(1, 23):
            cipher = elgamal.encrypt(m, 23, 5, keys.y, rng=random.Random(m))
            self.assertEqual(elgamal.decrypt(cipher.c1, cipher.c2, keys.x, 23), m)

    def test_lab_group(self):
        rng = random.Random(22)
        keys = elgamal.generate_keys(rng=rng)
        self.assertEqual((keys.p, keys.g), (P_2048, 2))
        self.assertTrue(1 < keys.x < P_2048 - 1)
        cipher = elgamal.encrypt(M, keys.p, keys.g, keys.y, rng=rng)
        self.assertEqual(elgamal.shared_mask(cipher.c1, keys.x, keys.p), pow(keys.y, cipher.k, keys.p))
        self.assertEqual(elgamal.decrypt(cipher.c1, cipher.c2, keys.x, keys.p), M)

    def test_a_new_k_every_time(self):
        rng = random.Random(1)
        keys = elgamal.generate_keys(rng=rng)
        first = elgamal.encrypt(M, keys.p, keys.g, keys.y, rng=rng)
        second = elgamal.encrypt(M, keys.p, keys.g, keys.y, rng=rng)
        self.assertNotEqual(first.c2, second.c2)  # the same message, two different cryptograms

    def test_wrong_private_key_fails(self):
        rng = random.Random(3)
        keys = elgamal.generate_keys(rng=rng)
        cipher = elgamal.encrypt(M, keys.p, keys.g, keys.y, rng=rng)
        self.assertNotEqual(elgamal.decrypt(cipher.c1, cipher.c2, keys.x + 1, keys.p), M)


class TestDiffieHellman(unittest.TestCase):
    def test_both_sides_get_the_same_secret(self):
        ex = diffie_hellman.exchange(rng=random.Random(3))
        self.assertEqual(ex.alice_secret, ex.bob_secret)
        self.assertEqual(ex.alice_secret, pow(2, ex.a * ex.b, P_2048))
        self.assertTrue(1 < ex.a < P_2048 - 1 and 1 < ex.b < P_2048 - 1)

    def test_small_example(self):
        # p = 23, g = 5, a = 6, b = 15: A = 8, B = 19, both get 2.
        ex = diffie_hellman.exchange(23, 5, rng=_Fixed([6, 15]))
        self.assertEqual((ex.big_a, ex.big_b, ex.alice_secret, ex.bob_secret), (8, 19, 2, 2))

    def test_aes_key_is_sha256_of_the_256_byte_secret(self):
        key = diffie_hellman.aes_key(5)
        self.assertEqual(len(key) * 8, 256)
        self.assertEqual(key, hashlib.sha256(b"\0" * 255 + b"\x05").digest())

    @unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
    def test_aes_round_trip_and_wrong_key(self):
        key = diffie_hellman.aes_key(12345)
        ciphertext, text = diffie_hellman.aes_demo(key, key, "Rusnac Nichita", bytes(16))
        self.assertEqual(text, "Rusnac Nichita")
        self.assertEqual(len(ciphertext), 16)  # 14 bytes + padding = one AES block
        with self.assertRaises(Exception):
            diffie_hellman.aes_demo(key, diffie_hellman.aes_key(54321), "Rusnac Nichita", bytes(16))


class _Fixed:
    """A stand-in for random.Random that returns given numbers."""

    def __init__(self, values):
        self.values = list(values)

    def randint(self, low, high):
        value = self.values.pop(0)
        assert low <= value <= high
        return value


if __name__ == "__main__":
    unittest.main()
