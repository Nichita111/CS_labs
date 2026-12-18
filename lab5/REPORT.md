# Lab 5 · Public-Key Cryptography

**Nichita Rusnac, FAF-242** · UTM, FCIM · Cryptography and Security · 27 November 2026

**Task:** using the message m = `Rusnac Nichita` and 2048-bit numbers:
- task 2.1: RSA keys, encryption and decryption
- task 2.2: ElGamal keys, encryption and decryption, with the p and g given in the lab
- task 3: a Diffie-Hellman key exchange between Alice and Bob for an AES-256 key

The lab came with two alternative requirement files; I did this one (*Criptografia cu chei publice*). The program is in Python 3.13 and uses only the standard library.

## 1. How I worked

The lab suggests Wolfram Alpha or Mathematica. I did the same arithmetic in Python, as in Lab 2:
- Python integers have no size limit.
- `pow(a, b, n)` is Wolfram's `PowerMod[a, b, n]`, and `pow(e, -1, phi)` is the modular inverse.

The program prints the equivalent Wolfram command next to every step, so each one can be repeated on the website.

The screen shows the first and last 16 digits of each number. Every value is saved in full to `results/rsa.txt`, `elgamal.txt` and `diffie_hellman.txt`, from the same runs as the screenshots.

**The message as a number.** As the note in the lab asks, each ASCII character becomes two hex digits, and the hex string is read as one number:
- `Rusnac Nichita` → `5275736E6163204E696368697461`
- in decimal, m = 1672463006731473618969817718027361

### Task 2.1: RSA

1. **Two random primes p ≠ q of 1024 bits.**
   - Random odd numbers with the top two bits set are tested until one passes the Miller–Rabin test with 40 rounds. The chance that a composite number passes is at most 2⁻⁸⁰.
   - Because the top two bits are set, n = p·q has exactly **2048 bits**.
2. **n = p·q and φ(n) = (p − 1)(q − 1).**
3. **e = 65537,** checked to be coprime with φ(n).
4. **d = e⁻¹ mod φ(n),** checked by e·d mod φ(n) = 1. The public key is (n, e); the private key is (n, d).
5. **Encryption:** c = mᵉ mod n.
6. **Decryption:** m′ = cᵈ mod n, which turns back into `Rusnac Nichita`.

![Figure 1. RSA](images/01_rsa.png)

*Figure 1. RSA with a 2048-bit n. All values are in `results/rsa.txt`.*

### Task 2.2: ElGamal

The lab gives the 2048-bit prime p and g = 2. My tests show three things about them:
- p is the prime `ffdhe2048` from RFC 7919.
- p is a **safe prime**: q = (p − 1)/2 is prime too.
- g = 2 generates the subgroup of order q.

The steps:
1. **Keys:** a random private x, 1 < x < p − 1, and the public y = gˣ mod p.
2. **Encryption:** a new random k for every message, then c₁ = gᵏ mod p and c₂ = m·yᵏ mod p.
3. **Decryption:**
   - s = c₁ˣ mod p, which equals yᵏ, the mask the sender used. The program checks this.
   - Then m′ = c₂·s⁻¹ mod p.

![Figure 2. ElGamal](images/02_elgamal.png)

*Figure 2. ElGamal on the lab's p and g. All values are in `results/elgamal.txt`.*

### Task 3: Diffie-Hellman for AES-256

1. **Alice:** picks a random secret a, 1 < a < p − 1, and sends A = gᵃ mod p.
2. **Bob:** picks a random secret b, 1 < b < p − 1, and sends B = gᵇ mod p. Both secrets come from the operating system's secure generator (`secrets`).
3. **The shared secret:** Alice computes Bᵃ and Bob computes Aᵇ. Both equal K = gᵃᵇ mod p.
4. **The AES key:**
   - K has 2048 bits, but AES-256 needs exactly 256.
   - I take **SHA-256 of K** (as 256 bytes). That gives exactly 256 bits, each depending on all of K.
   - This is safer than keeping 256 bits of K and throwing the rest away.
5. **The check:**
   - Alice encrypts the message with AES-256-CBC (`openssl enc`) using her key.
   - Bob decrypts it with his key and reads `Rusnac Nichita`.

![Figure 3. Diffie-Hellman](images/03_diffie_hellman.png)

*Figure 3. Both sides compute the same K and the same 256-bit key. All values are in `results/diffie_hellman.txt`.*

![Figure 4. Invalid input](images/04_invalid_input.png)

*Figure 4. A wrong menu option is rejected. So are a message with `ț`, because the lab's encoding is ASCII, and an empty message.*

## Tests

```
$ python3 -m unittest discover tests
Ran 30 tests ... OK
```

- **Checks against known sources:**
  - p is RFC 7919's prime, and it is a safe prime.
  - Miller–Rabin rejects Carmichael numbers and accepts Mersenne primes.
  - My primes are confirmed by `openssl prime`.
- **Small examples worked by hand:** RSA 61·53 and Diffie-Hellman with p = 23.
- **Round trips** with 2048-bit keys, and the AES encryption with the right and with a wrong key.
- **The menu itself,** driven with simulated input.

## Conclusions

- **The security comes from hard problems.** RSA's private key d is easy to compute from p and q, but finding p and q from a 2048-bit n is not feasible. ElGamal and Diffie-Hellman rely on discrete logarithms: A = gᵃ mod p is public, but a is not.
- **Textbook RSA is deterministic.** The same m always gives the same c, so real systems add random padding (OAEP). ElGamal is randomized by k, and Figure 2's c₁ and c₂ change on every run.
- **Diffie-Hellman agrees on a key but proves no identity.** Someone in the middle could run one exchange with Alice and another with Bob. Certificates or signatures (Lab 6) are needed to know who is on the other side.

## Source code

GitHub: **https://github.com/Nichita111/CS_labs/tree/main/lab5**

```
python3 main.py
python3 -m unittest discover tests -v
```
