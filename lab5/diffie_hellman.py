"""Diffie-Hellman key exchange (task 3): Alice and Bob agree on a 256-bit AES key
over the lab's 2048-bit prime p with the generator g = 2."""

import hashlib
import shutil
import subprocess
from dataclasses import dataclass

from number_theory import G, P_2048, SYSTEM_RANDOM


@dataclass(frozen=True)
class Exchange:
    p: int
    g: int
    a: int            # Alice's secret, random 1 < a < p - 1
    b: int            # Bob's secret, random 1 < b < p - 1
    big_a: int        # A = g^a mod p, sent by Alice in the open
    big_b: int        # B = g^b mod p, sent by Bob in the open
    alice_secret: int  # B^a mod p, computed by Alice
    bob_secret: int    # A^b mod p, computed by Bob


def exchange(p=P_2048, g=G, rng=SYSTEM_RANDOM):
    a = rng.randint(2, p - 2)
    b = rng.randint(2, p - 2)
    big_a, big_b = pow(g, a, p), pow(g, b, p)
    return Exchange(p, g, a, b, big_a, big_b, pow(big_b, a, p), pow(big_a, b, p))


def secret_bytes(secret, p=P_2048):
    """The shared secret as a fixed-length byte string (256 bytes for 2048 bits)."""
    return secret.to_bytes((p.bit_length() + 7) // 8, "big")


def aes_key(secret, p=P_2048):
    """AES-256 needs exactly 256 bits, but the secret has 2048. Hashing it with
    SHA-256 gives 256 bits that depend on every bit of the secret."""
    return hashlib.sha256(secret_bytes(secret, p)).digest()


def aes_demo(alice_key, bob_key, text, iv):
    """Alice encrypts `text` with AES-256-CBC and her key, Bob decrypts it with
    his (through the openssl command). Returns (ciphertext, decrypted text),
    or None when openssl is not installed."""
    openssl = shutil.which("openssl")
    if openssl is None:
        return None

    def aes(key, data, *mode):
        command = [openssl, "enc", "-aes-256-cbc", *mode, "-K", key.hex(), "-iv", iv.hex(), "-nosalt"]
        return subprocess.run(command, input=data, capture_output=True, check=True).stdout

    ciphertext = aes(alice_key, text.encode("ascii"))
    return ciphertext, aes(bob_key, ciphertext, "-d").decode("ascii")
