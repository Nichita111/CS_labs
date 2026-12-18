"""The two signature schemes of the lab, applied to the decimal value of a hash.

RSA (task 2):      s = h^d mod n;                     valid if s^e mod n = h
ElGamal (task 3):  r = g^k mod p, s = (h - x r) k^-1 mod (p - 1);
                                                    valid if y^r r^s = g^h (mod p)
"""

import math
from dataclasses import dataclass

from number_theory import G, P_2048, SYSTEM_RANDOM, random_prime

RSA_BITS = 3072
PUBLIC_EXPONENT = 65537


# ---------------------------------------------------------------- RSA

@dataclass(frozen=True)
class RsaKeys:
    p: int
    q: int
    n: int
    phi: int
    e: int
    d: int


def rsa_keys(bits=RSA_BITS, e=PUBLIC_EXPONENT, rng=SYSTEM_RANDOM):
    """Two primes of bits/2 bits with the top two bits set, so n has exactly `bits` bits."""
    while True:
        p, q = random_prime(bits // 2, rng), random_prime(bits // 2, rng)
        phi = (p - 1) * (q - 1)
        if p != q and math.gcd(e, phi) == 1:
            n = p * q
            assert n.bit_length() == bits
            return RsaKeys(p, q, n, phi, e, pow(e, -1, phi))


def rsa_sign(h, keys):
    """Only the owner of d can compute s."""
    if not 0 <= h < keys.n:
        raise ValueError("the hash must be smaller than n")
    return pow(h, keys.d, keys.n)


def rsa_verify(h, s, n, e):
    """Anyone with the public key (n, e) can check s."""
    return pow(s, e, n) == h % n


# ---------------------------------------------------------------- ElGamal

@dataclass(frozen=True)
class ElGamalKeys:
    p: int
    g: int
    x: int        # private, 1 < x < p - 1
    y: int        # public, g^x mod p


@dataclass(frozen=True)
class ElGamalSignature:
    k: int        # one-time secret, gcd(k, p - 1) = 1
    k_inverse: int
    r: int
    s: int


def elgamal_keys(p=P_2048, g=G, rng=SYSTEM_RANDOM):
    x = rng.randint(2, p - 2)
    return ElGamalKeys(p, g, x, pow(g, x, p))


def random_k(p, rng=SYSTEM_RANDOM):
    """k must be invertible modulo p - 1, or s cannot be computed."""
    while True:
        k = rng.randint(2, p - 2)
        if math.gcd(k, p - 1) == 1:
            return k


def elgamal_sign(h, keys, rng=SYSTEM_RANDOM, k=None):
    p = keys.p
    k = k or random_k(p, rng)
    k_inverse = pow(k, -1, p - 1)
    r = pow(keys.g, k, p)
    s = (h - keys.x * r) * k_inverse % (p - 1)
    return ElGamalSignature(k, k_inverse, r, s)


def elgamal_verify(h, r, s, p, g, y):
    """Returns (valid, left side y^r r^s mod p, right side g^h mod p)."""
    if not (0 < r < p and 0 <= s < p - 1):
        return False, None, None
    left = pow(y, r, p) * pow(r, s, p) % p
    right = pow(g, h, p)
    return left == right, left, right
