# Lab 6 · Hash Functions and Digital Signatures

**Nichita Rusnac, FAF-242** · UTM, FCIM · Cryptography and Security · 17 December 2026

**Task:** sign the message m from Lab 2, then check the signature:
- **task 2:** with an RSA signature, where n has at least 3072 bits
- **task 3:** with an ElGamal signature, on the 2048-bit p and the generator g = 2 given in the lab

**The hash functions.** My number in the group list is k = 19, so i = (19 mod 24) + 1 = **20** in both lists:
- **task 2 (RSA):** number 20 is **Whirlpool** (512 bits)
- **task 3 (ElGamal):** number 20 is **RIPEMD-320** (320 bits)

I wrote the program in Python 3.13, using only the standard library. As in labs 2 and 5, Python does the arithmetic the lab suggests doing in Wolfram. The program prints the equivalent Wolfram command at every step.

## 1. Theory

**A hash function** maps a message of any length to a short value of fixed length. A cryptographic hash must be:
- **one-way:** given h, finding an m with hash h is infeasible
- **collision-resistant:** finding two messages with the same hash is infeasible

A change of one bit in m changes about half the bits of the hash.

**A digital signature** is computed from the hash h(m) with the signer's private key, and anyone can check it with the public key. It proves three things:
- **authenticity:** only the owner of the private key could have produced it
- **integrity:** a changed message gives a different hash, and the check fails
- **non-repudiation:** the signer cannot later deny having signed

The hash keeps the signature short, because the arithmetic runs on 512 or 320 bits instead of the whole message.

**The RSA signature** uses the keys (n, e) and (n, d) of RSA encryption, in the opposite direction:
- **signing:** s = hᵈ mod n
- **checking:** sᵉ mod n = h

**The ElGamal signature.** The private key is x and the public key is y = gˣ mod p. For each signature, pick a new k with gcd(k, p − 1) = 1:
- **signing:** r = gᵏ mod p and s = (h − x·r)·k⁻¹ mod (p − 1)
- **checking:** yʳ·rˢ ≡ gʰ (mod p)

The check works because yʳ·rˢ = g^(x·r + k·s), and x·r + k·s ≡ h (mod p − 1), so it equals gʰ.

## 2. The message and the hashes

**The message m** is the plaintext I recovered in Lab 2 (variant 19), exactly as `python3 ../lab2/attack.py --full` prints it, without the blank lines around it. It has 3,940 characters and is hashed as UTF-8 (here plain ASCII). `message.py` rebuilds it from Lab 2's ciphertext and key, and a test checks that it matches Lab 2's output.

As in Lab 2, the text appears to come from a published book and the ciphertext is course material, so neither is in the repository. The report shows only the first words: "from these two fundamental principles for selecting…".

**Implementing the hashes.** Neither Wolfram nor Python's `hashlib` has Whirlpool or RIPEMD-320, so I wrote both in `hashes.py` from their specifications.

**Whirlpool** works on a state of 8 × 8 bytes:
- The S-box is built from three 4-bit mini-boxes.
- Each of the 10 rounds applies SubBytes, ShiftColumns, MixRows (a circulant matrix over GF(2⁸)) and AddRoundKey.
- The blocks are chained by Miyaguchi–Preneel: Hᵢ = W[Hᵢ₋₁](mᵢ) ⊕ Hᵢ₋₁ ⊕ mᵢ.

**RIPEMD-320** runs the two parallel lines of RIPEMD-160 (5 rounds × 16 steps each):
- RIPEMD-160 adds the two lines together at the end.
- RIPEMD-320 keeps them apart, so it has 10 words of state, and swaps one register between the lines after every round. That doubles the length of the output, but not its strength.

**Checking the hashes.** Each one is checked against an independent source:

| Hash | Checked against |
|---|---|
| Whirlpool | the ISO/IEC 10118-3 vectors, and `openssl dgst -whirlpool` on 12 random inputs of every awkward length |
| RIPEMD-160 (the code RIPEMD-320 shares) | Python's `hashlib.new("ripemd160")` |
| RIPEMD-320 | the authors' 7 test vectors, from "" to a million "a" |

The hashes of m:

```
Whirlpool(m)  = 7B7887B1A530A7E3D9CB7A30548CFDF7A49A27B1769A485B744E223118D61031
                2FAB3A5CDF9AD4B53D3863E871249E1706B0B09F1259F78ACFF67C3D02C7D904
RIPEMD-320(m) = 1D26B8D1CD9BFC7C5EB42910AB68324B40E128CA052AFBDD6D230E3ED70A13CB00BF48DFC37638B7
```

The Whirlpool value is the same one `openssl dgst -whirlpool` gives. As the lab asks, the signatures use the decimal value of the hash, `FromDigits[hex, 16]` in Wolfram.

## 3. Task 2: RSA signature with Whirlpool

1. **The hash:** h = Whirlpool(m) as a decimal number. It has 154 digits.
2. **Keys:**
   - Two random primes p ≠ q of 1536 bits, each tested with Miller–Rabin (40 rounds).
   - Their top two bits are set, so n = p·q has exactly **3072 bits**.
   - e = 65537, and d = e⁻¹ mod φ(n), checked by e·d mod φ(n) = 1.
3. **Signing:** s = hᵈ mod n, with the private key.
4. **Checking:** sᵉ mod n is computed with the public key. It equals h, so the signature is valid.
5. **A changed message:** I changed one letter of m. Its hash h′ is completely different, so sᵉ mod n ≠ h′ and the signature is rejected.

![Figure 1. RSA signature with Whirlpool](images/01_rsa_whirlpool.png)

*Figure 1. The whole procedure on the message of Lab 2. All values are in full in `results/rsa_whirlpool.txt`.*

## 4. Task 3: ElGamal signature with RIPEMD-320

The lab's note puts p under "task 2", but p is a parameter of ElGamal, so I used it in task 3. p is the prime `ffdhe2048` of RFC 7919, the same as in Lab 5.

1. **The hash:** h = RIPEMD-320(m) as a decimal number. It has 96 digits.
2. **Keys:** a random private x, 1 < x < p − 1, and the public y = gˣ mod p.
3. **Signing:**
   - Choose a random one-time k with gcd(k, p − 1) = 1, so that k⁻¹ mod (p − 1) exists.
   - Compute r = gᵏ mod p and s = (h − x·r)·k⁻¹ mod (p − 1).
4. **Checking:** yʳ·rˢ mod p and gʰ mod p are equal, so the signature is valid.
5. **A changed message:** the same signature on m with one letter changed gives a different gʰ′, so it is rejected.

![Figure 2. ElGamal signature with RIPEMD-320](images/02_elgamal_ripemd320.png)

*Figure 2. All values are in full in `results/elgamal_ripemd320.txt`.*

![Figure 3. Invalid input](images/03_invalid_input.png)

*Figure 3. The program rejects a wrong menu option and a file that does not exist. Pressing Enter then signs the Lab 2 message.*

## 5. Tests

```
$ python3 -m unittest discover tests
Ran 21 tests in 31.8s
OK
```

- **The hashes:**
  - the vectors and the OpenSSL comparison above
  - the S-box is a permutation of 0–255
  - the output sizes
- **RSA:**
  - a small example worked by hand (61·53)
  - n has exactly 3072 bits
  - a changed hash or signature is rejected
- **ElGamal:**
  - a small example worked by hand (p = 23, g = 5, x = 6, k = 3 gives r = 10, s = 20)
  - k is always coprime with p − 1
  - a wrong hash, a wrong public key and out-of-range r or s are all rejected
- **The message:** it is the same as Lab 2's `--full` output, plus checks on reading another file.
- **The menu:** driven with simulated input, including the Whirlpool value of a known pangram.

The tests that need Lab 2's ciphertext are skipped when it is missing.

## 6. Conclusions

- **The signature is only as strong as the hash.**
  - A collision h(m₁) = h(m₂) would make a signature on m₁ valid for m₂ as well.
  - That is why MD4, MD5 and SHA-1 are no longer used for signatures.
  - Whirlpool (512 bits) and RIPEMD-320 (whose security is that of RIPEMD-160) have no known practical attacks.
- **One changed letter breaks the signature.** In both figures the hash of the changed message is unrelated to the original's, so verification fails.
- **ElGamal needs a new, secret k every time.**
  - If k leaks, x = (h − k·s)·r⁻¹ mod (p − 1).
  - If k is reused for two messages, it can be computed from the two signatures.
  - RSA has no such per-signature secret, but textbook RSA on a bare hash is not used in practice either. Real systems add padding (PSS).
- **The sizes.**
  - The RSA signature has 3072 bits, the size of n.
  - The ElGamal signature (r, s) has two numbers of 2048 bits each.
  - The hash fits easily below either modulus.

## 7. Source code

GitHub: **https://github.com/Nichita111/CS_labs/tree/main/lab6**

```
python3 main.py                         # needs ../lab2/data/V19.txt for the Lab 2 message
python3 -m unittest discover tests -v
```
