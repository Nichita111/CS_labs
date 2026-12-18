"""ElGamal (task 2.2) over the lab's 2048-bit prime p with the generator g = 2."""

from dataclasses import dataclass

from number_theory import G, P_2048, SYSTEM_RANDOM


@dataclass(frozen=True)
class ElGamalKeys:
    p: int
    g: int
    x: int        # private key, random 1 < x < p - 1
    y: int        # public key g^x mod p


@dataclass(frozen=True)
class Ciphertext:
    k: int        # the sender's one-time secret, random 1 < k < p - 1
    c1: int       # g^k mod p
    c2: int       # m * y^k mod p


def generate_keys(p=P_2048, g=G, rng=SYSTEM_RANDOM):
    x = rng.randint(2, p - 2)
    return ElGamalKeys(p, g, x, pow(g, x, p))


def encrypt(m, p, g, y, rng=SYSTEM_RANDOM):
    """The mask y^k hides m; c1 = g^k lets only the owner of x rebuild it.
    A new k is drawn for every message."""
    if not 0 < m < p:
        raise ValueError("the message must be a number from 1 to p - 1")
    k = rng.randint(2, p - 2)
    return Ciphertext(k, pow(g, k, p), m * pow(y, k, p) % p)


def shared_mask(c1, x, p):
    """s = c1^x = g^(kx) = y^k mod p: the same mask the sender used."""
    return pow(c1, x, p)


def decrypt(c1, c2, x, p):
    """m = c2 * s^-1 mod p."""
    return c2 * pow(shared_mask(c1, x, p), -1, p) % p
