# Lab 5 · Public-Key Cryptography and PKI

**Nichita Rusnac, FAF-242** · UTM, FCIM · Cryptography and Security · 27 November 2026

This lab has two parts, from the two requirement files:

1. **Public-key cryptography** (`public_key/`):
   - task 2.1: RSA
   - task 2.2: ElGamal
   - task 3: a Diffie-Hellman key exchange for AES-256

   All three use the message m = `Rusnac Nichita` and 2048-bit numbers.
2. **PKI and digital signatures** (`pki/`): an internal certificate authority built with OpenSSL.
   - It issues and revokes user certificates.
   - Users sign files, and anyone can verify the signatures.

Both programs are in Python 3.13 and use only the standard library. Part 2 calls the `openssl` command, version 3 or newer.

## Part 1. RSA, ElGamal and Diffie-Hellman

The lab suggests Wolfram Alpha or Mathematica. I did the same arithmetic in Python, as in Lab 2:
- Python integers have no size limit.
- `pow(a, b, n)` is Wolfram's `PowerMod[a, b, n]`, and `pow(e, -1, phi)` is the modular inverse.

The program prints the equivalent Wolfram command next to every step, so each one can be repeated on the website.

The screen shows the first and last 16 digits of each number. Every value is saved in full to `public_key/results/rsa.txt`, `elgamal.txt` and `diffie_hellman.txt`, from the same runs as the screenshots.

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

![Figure 1. RSA](public_key/images/01_rsa.png)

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

![Figure 2. ElGamal](public_key/images/02_elgamal.png)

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

![Figure 3. Diffie-Hellman](public_key/images/03_diffie_hellman.png)

*Figure 3. Both sides compute the same K and the same 256-bit key. All values are in `results/diffie_hellman.txt`.*

![Figure 4. Invalid input](public_key/images/04_invalid_input.png)

*Figure 4. A wrong menu option is rejected. So are a message with `ț`, because the lab's encoding is ASCII, and an empty message.*

## Part 2. PKI with OpenSSL

The program `pki/main.py` keeps the CA in `pki/data/`:
- `ca/`: the CA's key, certificate, database `index.txt` and revocation list `crl.pem`
- `users/<name>/`: each user's key, request and certificate

Every `openssl` command it runs is printed in grey, so the screenshots also document the commands. The CA passphrase reaches openssl through an environment variable, never on the command line, and it is never printed.

| Requirement | How it is met |
|---|---|
| RSA keys | `openssl genpkey -algorithm RSA` for the CA and for every user |
| CA key of 4096 bits | `rsa_keygen_bits:4096`; the key is also encrypted with AES-256 under a passphrase |
| Self-signed CA certificate for 3650 days | `openssl req -x509 -days 3650`, with `CA:true` and `keyCertSign, cRLSign` |
| User keys of at least 2048 bits, valid 365 days | `rsa_keygen_bits:2048`; `openssl ca -days 365`, with `CA:false` and `digitalSignature` |
| Issue and revoke | `openssl ca` signs a request; `openssl ca -revoke` with a reason, then a new CRL (`-gencrl`) |
| Sign and verify files | `openssl dgst -sha256 -sign` (RSA with SHA-256); verifying checks the certificate (`openssl verify -crl_check`) and then the signature (`dgst -verify`) |

A signature counts as valid only if **both checks pass**:
1. **The certificate:** issued by our CA, in date, and not on the CRL.
2. **The signature:** it matches the file and the public key in that certificate.

The PDF's title says DSA, but its requirements ask for RSA keys, so the signatures are RSA signatures. DSA would only change the key type.

![Figure 5. Creating the CA](pki/images/01_create_ca.png)

*Figure 5. The root CA: an RSA-4096 key encrypted with AES-256, and a self-signed certificate valid for 3650 days.*

![Figure 6. Issuing a certificate](pki/images/02_issue_alice.png)

*Figure 6. Alice gets an RSA-2048 key and a certificate signed by the CA, valid for 365 days.*

![Figure 7. A second user and the list](pki/images/03_issue_bob.png)

*Figure 7. Bob gets a certificate too. The list is read from the CA's database.*

![Figure 8. Signing and verifying](pki/images/04_sign_verify.png)

*Figure 8. Alice signs `documents/contract.txt`. The signature has 256 bytes, the size of her 2048-bit key, and it verifies.*

![Figure 9. Tampering is detected](pki/images/05_tampered.png)

*Figure 9. Two rejected cases:*
- *The same signature on a copy of the contract where 500 MDL became 5000 MDL.*
- *The same contract checked as if Bob had signed it.*

![Figure 10. Revocation](pki/images/06_revoke.png)

*Figure 10. Alice's key is reported compromised. Her certificate is revoked and the new CRL lists it.*

![Figure 11. After revocation](pki/images/07_after_revocation.png)

*Figure 11. After revocation:*
- *Alice's old signature still matches mathematically, but it is no longer trusted, because her certificate is on the CRL.*
- *Alice may no longer sign.*

![Figure 12. Invalid input](pki/images/08_invalid_input.png)

*Figure 12. The program rejects:*
- *a wrong menu option*
- *an invalid user name, and a name that was already used*
- *an unknown user*
- *a wrong revocation reason*
- *a wrong CA passphrase*

## Tests

```
public_key$ python3 -m unittest discover tests      Ran 30 tests ... OK
pki$        python3 -m unittest discover tests      Ran 29 tests ... OK
```

**Part 1** tests:
- **Checks against known sources:**
  - p is RFC 7919's prime, and it is a safe prime.
  - Miller–Rabin rejects Carmichael numbers and accepts Mersenne primes.
  - My primes are confirmed by `openssl prime`.
- **Small examples worked by hand:** RSA 61·53 and Diffie-Hellman with p = 23.
- **Round trips** with 2048-bit keys, and the AES encryption with the right and with a wrong key.

**Part 2** tests run the real `openssl` in a temporary folder:
- the key sizes and validity periods
- the CA and user extensions
- that the CA key is encrypted
- signing and verifying
- a changed file and a wrong signer
- that the CRL contains the revoked serial number
- that a revoked user can't sign
- a wrong passphrase
- the whole menu, with simulated input

## Conclusions

- **The security comes from hard problems.** RSA's private key d is easy to compute from p and q, but finding p and q from a 2048-bit n is not feasible. ElGamal and Diffie-Hellman rely on discrete logarithms: A = gᵃ mod p is public, but a is not.
- **Textbook RSA is deterministic.** The same m always gives the same c, so real systems add random padding (OAEP). ElGamal is randomized by k, and Figure 2's c₁ and c₂ change on every run.
- **Diffie-Hellman agrees on a key but proves no identity.** Someone in the middle could run one exchange with Alice and another with Bob. Certificates from a PKI, as in part 2, solve this.
- **A PKI is about trust, not only mathematics.** Figure 11 shows a signature that is mathematically correct but rejected, because the CA revoked the key. Without a trusted timestamp, nobody can tell whether a signature was made before the revocation, so all of them are distrusted.

## Source code

GitHub: **https://github.com/Nichita111/CS_labs/tree/main/lab5**

```
cd public_key && python3 main.py      # part 1
cd pki && python3 main.py             # part 2 (needs OpenSSL 3+; set OPENSSL if it isn't on the PATH)
python3 -m unittest discover tests    # in either folder
```
