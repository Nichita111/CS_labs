"""The two hash functions of my variant, written from their specifications,
because neither Python's hashlib nor Wolfram has them:

    whirlpool(data)  -> 64 bytes   (Barreto and Rijmen, ISO/IEC 10118-3)
    ripemd320(data)  -> 40 bytes   (Dobbertin, Bosselaers and Preneel)

ripemd160() shares almost all of RIPEMD-320's code; it is here so that the
shared part can be checked against hashlib's RIPEMD-160.
"""

import struct

# ---------------------------------------------------------------- Whirlpool
#
# The 8 x 8 byte state is changed by 10 rounds of
#   SubBytes -> ShiftColumns -> MixRows -> AddRoundKey,
# a block cipher W keyed by the chaining value; the compression function is
# Miyaguchi-Preneel: H_i = W[H_(i-1)](m_i) xor H_(i-1) xor m_i.

_E = [0x1, 0xB, 0x9, 0xC, 0xD, 0x6, 0xF, 0x3, 0xE, 0x8, 0x7, 0x4, 0xA, 0x2, 0x5, 0x0]
_R = [0x7, 0xC, 0xB, 0xD, 0xE, 0x4, 0x9, 0xF, 0x6, 0x3, 0x8, 0xA, 0x2, 0x5, 0x1, 0x0]
_E_INV = [_E.index(i) for i in range(16)]


def _s_box_entry(u):
    """The S-box is built from three 4-bit mini-boxes E, E^-1 and R."""
    a, b = _E[u >> 4], _E_INV[u & 0xF]
    r = _R[a ^ b]
    return (_E[a ^ r] << 4) | _E_INV[b ^ r]


S_BOX = [_s_box_entry(u) for u in range(256)]
_ROUNDS = 10
_MIX = (0x01, 0x01, 0x04, 0x01, 0x08, 0x05, 0x02, 0x09)  # first row of the circulant matrix C


def _gf_mul(a, b):
    """Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1 (0x11D)."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11D
        b >>= 1
    return result


_MUL = {c: [_gf_mul(x, c) for x in range(256)] for c in set(_MIX)}


def _round(state, key):
    """rho[key]: state and key are 64-byte lists, row by row."""
    sub = [S_BOX[x] for x in state]
    # ShiftColumns: column j moves down by j rows.
    shifted = [sub[((i - j) % 8) * 8 + j] for i in range(8) for j in range(8)]
    out = []
    for i in range(8):
        row = shifted[i * 8:i * 8 + 8]
        for j in range(8):
            value = 0
            for k in range(8):
                value ^= _MUL[_MIX[(j - k) % 8]][row[k]]
            out.append(value ^ key[i * 8 + j])
    return out


_ROUND_CONSTANTS = [S_BOX[8 * (r - 1):8 * r] + [0] * 56 for r in range(1, _ROUNDS + 1)]


def _whirlpool_block(chain, block):
    key = list(chain)
    state = [b ^ k for b, k in zip(block, key)]
    for constant in _ROUND_CONSTANTS:
        key = _round(key, constant)
        state = _round(state, key)
    return [s ^ h ^ m for s, h, m in zip(state, chain, block)]


def whirlpool(data):
    bit_length = len(data) * 8
    padded = data + b"\x80"
    padded += b"\0" * ((32 - len(padded) % 64) % 64)  # leave 32 bytes for the length
    padded += bit_length.to_bytes(32, "big")
    chain = [0] * 64
    for start in range(0, len(padded), 64):
        chain = _whirlpool_block(chain, list(padded[start:start + 64]))
    return bytes(chain)


# ---------------------------------------------------------------- RIPEMD
#
# Two parallel lines of 5 x 16 steps over the same 16-word block. RIPEMD-160
# adds the lines together at the end; RIPEMD-320 keeps them apart (10 words of
# state) and swaps one register between the lines after every round.

_MASK = 0xFFFFFFFF

_R_LEFT = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
]
_R_RIGHT = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
]
_S_LEFT = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
]
_S_RIGHT = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
]
_K_LEFT = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
_K_RIGHT = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]


def _f(j, x, y, z):
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | ~y) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _rol(x, n):
    x &= _MASK
    return ((x << n) | (x >> (32 - n))) & _MASK


def _step(j, a, b, c, d, e, x, side):
    if side == "left":
        t = _rol(a + _f(j, b, c, d) + x[_R_LEFT[j]] + _K_LEFT[j // 16], _S_LEFT[j]) + e
    else:
        t = _rol(a + _f(79 - j, b, c, d) + x[_R_RIGHT[j]] + _K_RIGHT[j // 16], _S_RIGHT[j]) + e
    return e, t & _MASK, b, _rol(c, 10), d  # the new a, b, c, d, e


def _md_padding(data):
    """MD4-style padding: a 1 bit, zeros, the length in bits (64 bits, little-endian)."""
    padded = data + b"\x80" + b"\0" * ((55 - len(data)) % 64)
    return padded + struct.pack("<Q", (len(data) * 8) & 0xFFFFFFFFFFFFFFFF)


def ripemd160(data):
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    padded = _md_padding(data)
    for start in range(0, len(padded), 64):
        x = struct.unpack("<16I", padded[start:start + 64])
        left, right = list(h), list(h)
        for j in range(80):
            left = list(_step(j, *left, x, "left"))
            right = list(_step(j, *right, x, "right"))
        a, b, c, d, e = left
        a2, b2, c2, d2, e2 = right
        h = [(h[1] + c + d2) & _MASK, (h[2] + d + e2) & _MASK, (h[3] + e + a2) & _MASK,
             (h[4] + a + b2) & _MASK, (h[0] + b + c2) & _MASK]
    return struct.pack("<5I", *h)


_SWAPS = {15: 1, 31: 3, 47: 0, 63: 2, 79: 4}  # after this step, swap register (a=0 ... e=4)


def ripemd320(data):
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0,
         0x76543210, 0xFEDCBA98, 0x89ABCDEF, 0x01234567, 0x3C2D1E0F]
    padded = _md_padding(data)
    for start in range(0, len(padded), 64):
        x = struct.unpack("<16I", padded[start:start + 64])
        left, right = h[:5], h[5:]
        for j in range(80):
            left = list(_step(j, *left, x, "left"))
            right = list(_step(j, *right, x, "right"))
            if j in _SWAPS:
                k = _SWAPS[j]
                left[k], right[k] = right[k], left[k]
        h = [(v + w) & _MASK for v, w in zip(h, left + right)]
    return struct.pack("<10I", *h)
