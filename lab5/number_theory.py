"""Number theory and message encoding shared by RSA, ElGamal and Diffie-Hellman.

Python's integers have no size limit, so the 2048-bit arithmetic that the lab
does in Wolfram is done here with the built-in pow():
    pow(a, b, n)   is PowerMod[a, b, n]
    pow(a, -1, n)  is PowerMod[a, -1, n] (the modular inverse)
"""

import secrets

SYSTEM_RANDOM = secrets.SystemRandom()  # the operating system's secure generator

# The 2048-bit prime given in the lab for ElGamal and Diffie-Hellman, with the
# generator g = 2. It is the prime "ffdhe2048" of RFC 7919.
P_2048 = int(
    "3231700607131100730015351347782516336248805713348907517458843413926"
    "980683413621000279205636264016468545855635793533081692882902308057347"
    "262527355474246124574102620252791657297286270630032526342821314576693"
    "141422365422094111134862999165747826803423055308634905063555771221918"
    "789033272956969612974385624174123623722519734640269185579776797682301"
    "462539793305801522685873076119753243646747585546071504389684494036613"
    "049769781285429595865959756705128385213278446852292550456827287911372"
    "009893187395914337417583782600027803497319855206060753323412260325468"
    "4088120031105907484281003994966956119696956248629032338072839127039"
)
G = 2

_SMALL_PRIMES = [n for n in range(3, 1000, 2) if all(n % d for d in range(3, int(n ** 0.5) + 1, 2))]


def is_probable_prime(n, rounds=40, rng=SYSTEM_RANDOM):
    """Miller-Rabin test. A composite passes one round with probability at
    most 1/4, so 40 rounds leave at most 4^-40 = 2^-80."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    for prime in _SMALL_PRIMES:  # cheap filter before the expensive test
        if n % prime == 0:
            return n == prime
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        x = pow(rng.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits, rng=SYSTEM_RANDOM):
    """A random prime of exactly `bits` bits whose two top bits are 1, so the
    product of two such primes has exactly 2 * bits bits."""
    while True:
        candidate = rng.getrandbits(bits) | (0b11 << (bits - 2)) | 1
        if is_probable_prime(candidate, rng=rng):
            return candidate


def text_to_hex(text):
    """'Ab' -> '4162': two hex digits per ASCII character."""
    return text.encode("ascii").hex().upper()


def text_to_number(text):
    """The lab's encoding: ASCII characters -> hex -> one decimal number."""
    return int(text_to_hex(text), 16)


def number_to_text(number):
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
    return raw.decode("ascii")


def digits(number):
    return len(str(number))
