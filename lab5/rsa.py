"""RSA (task 2.1): keys with a 2048-bit modulus, encryption and decryption."""

import math
from dataclasses import dataclass

from number_theory import SYSTEM_RANDOM, random_prime

PUBLIC_EXPONENT = 65537  # 2^16 + 1: prime, and fast to use (only two 1 bits)


@dataclass(frozen=True)
class RsaKeys:
    p: int
    q: int
    n: int        # public modulus p * q
    phi: int      # Euler's function (p - 1)(q - 1), secret
    e: int        # public exponent
    d: int        # private exponent, e * d = 1 (mod phi)


def generate_keys(bits=2048, e=PUBLIC_EXPONENT, rng=SYSTEM_RANDOM):
    while True:
        p = random_prime(bits // 2, rng)
        q = random_prime(bits // 2, rng)
        phi = (p - 1) * (q - 1)
        if p != q and math.gcd(e, phi) == 1:
            n = p * q
            assert n.bit_length() == bits
            return RsaKeys(p, q, n, phi, e, pow(e, -1, phi))


def encrypt(m, n, e):
    """c = m^e mod n, with the public key (n, e)."""
    if not 0 <= m < n:
        raise ValueError("the message must be a number from 0 to n - 1")
    return pow(m, e, n)


def decrypt(c, n, d):
    """m = c^d mod n, with the private key (n, d)."""
    return pow(c, d, n)
