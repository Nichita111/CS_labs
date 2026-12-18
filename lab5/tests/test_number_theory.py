import random
import shutil
import subprocess
import unittest

from number_theory import (G, P_2048, is_probable_prime, number_to_text, random_prime, text_to_hex,
                           text_to_number)

# RFC 7919, appendix A.1: the 2048-bit finite field group "ffdhe2048".
FFDHE2048 = int(
    "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9"
    "7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935"
    "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB"
    "B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61"
    "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA"
    "886B423861285C97FFFFFFFFFFFFFFFF", 16)


class TestThePrimeOfTheLab(unittest.TestCase):
    def test_is_the_rfc_7919_prime(self):
        self.assertEqual(P_2048, FFDHE2048)
        self.assertEqual(P_2048.bit_length(), 2048)
        self.assertEqual(G, 2)

    def test_is_a_safe_prime(self):
        q = (P_2048 - 1) // 2
        self.assertTrue(is_probable_prime(P_2048))
        self.assertTrue(is_probable_prime(q))

    def test_g_generates_the_subgroup_of_order_q(self):
        q = (P_2048 - 1) // 2
        self.assertEqual(pow(G, q, P_2048), 1)   # the order of 2 divides q ...
        self.assertNotEqual(pow(G, 2, P_2048), 1)  # ... and is not 1 or 2, so it is q


class TestPrimes(unittest.TestCase):
    def test_small_numbers(self):
        primes = [n for n in range(200) if is_probable_prime(n)]
        expected = [n for n in range(2, 200) if all(n % d for d in range(2, n))]
        self.assertEqual(primes, expected)

    def test_carmichael_numbers_are_caught(self):
        for n in [561, 1105, 1729, 2465, 2821, 6601, 8911, 41041, 825265]:
            self.assertFalse(is_probable_prime(n), n)

    def test_known_large_numbers(self):
        self.assertTrue(is_probable_prime(2 ** 127 - 1))
        self.assertTrue(is_probable_prime(2 ** 521 - 1))
        self.assertFalse(is_probable_prime(2 ** 128 + 1))
        self.assertFalse(is_probable_prime((2 ** 127 - 1) * (2 ** 89 - 1)))

    def test_random_prime_has_exact_size_and_top_bits(self):
        rng = random.Random(5)
        for bits in (16, 64, 512):
            p = random_prime(bits, rng)
            self.assertEqual(p.bit_length(), bits)
            self.assertEqual(p >> (bits - 2), 0b11)
            self.assertTrue(is_probable_prime(p))

    @unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
    def test_openssl_agrees_on_a_1024_bit_prime(self):
        p = random_prime(1024, random.Random(2))
        out = subprocess.run(["openssl", "prime", str(p)], capture_output=True, text=True).stdout
        self.assertIn("is prime", out)
        out = subprocess.run(["openssl", "prime", str(p * 3)], capture_output=True, text=True).stdout
        self.assertIn("is not prime", out)


class TestEncoding(unittest.TestCase):
    def test_name_through_ascii_hex(self):
        self.assertEqual(text_to_hex("Rusnac Nichita"), "5275736E6163204E696368697461")
        self.assertEqual(text_to_number("Rusnac Nichita"), 0x5275736E6163204E696368697461)
        self.assertEqual(text_to_number("Rusnac Nichita"), 1672463006731473618969817718027361)

    def test_round_trip(self):
        for text in ["A", "Rusnac Nichita", "~ !", "x" * 255]:
            self.assertEqual(number_to_text(text_to_number(text)), text)


if __name__ == "__main__":
    unittest.main()
