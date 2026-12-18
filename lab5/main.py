"""Interactive console program for Laboratory Work No. 5, part 1:
RSA (task 2.1), ElGamal (task 2.2) and the Diffie-Hellman key exchange (task 3).

The numbers have hundreds of digits, so the screen shows their first and last
digits; every value is saved in full to results/<task>.txt.
"""

import os
import sys
from datetime import datetime
from pathlib import Path

import diffie_hellman
import elgamal
import rsa
from number_theory import G, P_2048, SYSTEM_RANDOM, digits, number_to_text, text_to_hex, text_to_number
from validation import parse_message

USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ
LABEL_WIDTH = 15
INDENT = "  "
SHOWN_DIGITS = 16
RESULTS_DIR = Path(__file__).resolve().parent / "results"


def _paint(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def bold(text):
    return _paint(text, "1")


def dim(text):
    return _paint(text, "2")


def red(text):
    return _paint(text, "31")


def green(text):
    return _paint(text, "1;32")


def cyan(text):
    return _paint(text, "36")


def short(number):
    """1234567890...  -> '1234567890123456…6543210987654321  (617 digits, 2048 bits)'."""
    text = str(number)
    if len(text) <= 2 * SHOWN_DIGITS + 8:
        return text
    return f"{text[:SHOWN_DIGITS]}…{text[-SHOWN_DIGITS:]}  {dim(f'({len(text)} digits, {number.bit_length()} bits)')}"


class Transcript:
    """Prints the steps of a task (numbers shortened) and keeps them in full
    for the results file."""

    def __init__(self, title):
        self.lines = [title, "=" * len(title), f"run on {datetime.now():%Y-%m-%d %H:%M}"]

    def step(self, title, wolfram=None):
        print()
        print(f"{INDENT}{bold(title)}")
        self.lines += ["", title]
        if wolfram:
            print(f"{INDENT}   {dim('Wolfram: ' + wolfram)}")
            self.lines.append(f"   Wolfram: {wolfram}")

    def value(self, label, value):
        shown = short(value) if isinstance(value, int) else value
        print(f"{INDENT}   {label.ljust(LABEL_WIDTH)} {shown}")
        self.lines.append(f"   {label} = {value}")

    def check(self, passed, text):
        print(f"{INDENT}   {green('✓ ' + text) if passed else red('✗ ' + text)}")
        self.lines.append(f"   {'✓' if passed else '✗ FAILED:'} {text}")

    def save(self, name):
        RESULTS_DIR.mkdir(exist_ok=True)
        path = RESULTS_DIR / f"{name}.txt"
        path.write_text("\n".join(self.lines) + "\n", encoding="utf-8")
        print()
        print(dim(f"{INDENT}All values in full: results/{path.name}"))


def menu():
    return "\n".join([
        bold("Public-key cryptography · RSA, ElGamal, Diffie-Hellman"),
        "",
        "  1  RSA: keys, encryption, decryption          (task 2.1)",
        "  2  ElGamal: keys, encryption, decryption      (task 2.2)",
        "  3  Diffie-Hellman key exchange for AES-256    (task 3)",
        "  0  Exit",
        "",
    ])


def ask(label, parser, indent=INDENT, width=LABEL_WIDTH + 3):
    """Ask until `parser` accepts the input; show its error message otherwise."""
    prompt = f"{indent}{label.ljust(width)} {cyan('›')} "
    while True:
        raw = input(prompt)
        try:
            return parser(raw)
        except ValueError as exc:
            print(red(f"{INDENT}✗ {exc} Try again."))


def parse_menu_option(raw):
    option = raw.strip()
    if option not in ("0", "1", "2", "3"):
        raise ValueError(f"invalid option {option!r}; choose 1, 2, 3 or 0.")
    return option


def message_as_number(t, message):
    hex_digits = text_to_hex(message)
    t.step("1. The message as a number: ASCII → hex → decimal", f'FromDigits["{hex_digits}", 16]')
    t.value("message", message)
    t.value("hex", hex_digits)
    m = text_to_number(message)
    t.value("m", m)
    return m


def task_rsa(rng=None):
    print(bold("RSA"))
    message = ask("message", parse_message)
    rng = rng or SYSTEM_RANDOM
    t = Transcript("RSA (task 2.1)")
    m = message_as_number(t, message)

    keys = rsa.generate_keys(rng=rng)
    t.step("2. Two random primes of 1024 bits, p ≠ q (top two bits set, so n has 2048 bits)",
           "p = RandomPrime[{3*2^1022, 2^1024 - 1}]")
    t.value("p", keys.p)
    t.value("q", keys.q)
    t.step("3. The modulus n = p·q and Euler's function φ(n) = (p − 1)(q − 1)",
           "n = p*q;  phi = (p - 1)*(q - 1)")
    t.value("n", keys.n)
    t.value("φ(n)", keys.phi)
    t.step("4. The public exponent e, which must be coprime with φ(n)", "GCD[e, phi]")
    t.value("e", keys.e)
    t.value("gcd(e, φ(n))", 1)
    t.step("5. The private exponent d = e⁻¹ mod φ(n)", "d = PowerMod[e, -1, phi]")
    t.value("d", keys.d)
    t.check(keys.e * keys.d % keys.phi == 1, "e·d mod φ(n) = 1")
    print(f"{INDENT}   {dim('public key (n, e), private key (n, d)')}")

    c = rsa.encrypt(m, keys.n, keys.e)
    t.step("6. Encryption with the public key: c = m^e mod n", "c = PowerMod[m, e, n]")
    t.value("c", c)
    decrypted = rsa.decrypt(c, keys.n, keys.d)
    t.step("7. Decryption with the private key: m' = c^d mod n", "PowerMod[c, d, n]")
    t.value("m'", decrypted)
    t.value("as text", number_to_text(decrypted))
    t.check(decrypted == m, "m' = m: the message is recovered")
    t.save("rsa")


def task_elgamal(rng=None):
    print(bold("ElGamal"))
    message = ask("message", parse_message)
    rng = rng or SYSTEM_RANDOM
    t = Transcript("ElGamal (task 2.2)")
    m = message_as_number(t, message)

    t.step("2. The public parameters from the lab: a 2048-bit prime p and the generator g")
    t.value("p", P_2048)
    t.value("g", G)
    keys = elgamal.generate_keys(rng=rng)
    t.step("3. Keys: a random private x, 1 < x < p − 1, and the public y = g^x mod p",
           "x = RandomInteger[{2, p - 2}];  y = PowerMod[g, x, p]")
    t.value("x", keys.x)
    t.value("y", keys.y)

    cipher = elgamal.encrypt(m, keys.p, keys.g, keys.y, rng=rng)
    t.step("4. Encryption with y and a one-time random k: c1 = g^k mod p, c2 = m·y^k mod p",
           "k = RandomInteger[{2, p - 2}];  c1 = PowerMod[g, k, p];  c2 = Mod[m*PowerMod[y, k, p], p]")
    t.value("k", cipher.k)
    t.value("c1", cipher.c1)
    t.value("c2", cipher.c2)

    s = elgamal.shared_mask(cipher.c1, keys.x, keys.p)
    decrypted = elgamal.decrypt(cipher.c1, cipher.c2, keys.x, keys.p)
    t.step("5. Decryption with x: s = c1^x mod p, then m' = c2·s⁻¹ mod p",
           "s = PowerMod[c1, x, p];  Mod[c2*PowerMod[s, -1, p], p]")
    t.value("s", s)
    t.check(s == pow(keys.y, cipher.k, keys.p), "s = y^k mod p, the mask used by the sender")
    t.value("m'", decrypted)
    t.value("as text", number_to_text(decrypted))
    t.check(decrypted == m, "m' = m: the message is recovered")
    t.save("elgamal")


def task_diffie_hellman(rng=None):
    print(bold("Diffie-Hellman"))
    message = ask("message for AES", parse_message)
    rng = rng or SYSTEM_RANDOM
    t = Transcript("Diffie-Hellman key exchange for AES-256 (task 3)")

    t.step("1. Public parameters, known to everyone: the 2048-bit prime p and the generator g")
    t.value("p", P_2048)
    t.value("g", G)
    ex = diffie_hellman.exchange(rng=rng)
    t.step("2. Alice picks a secret a, 1 < a < p − 1, and sends A = g^a mod p",
           "a = RandomInteger[{2, p - 2}];  A = PowerMod[g, a, p]")
    t.value("a (secret)", ex.a)
    t.value("A (sent)", ex.big_a)
    t.step("3. Bob picks a secret b, 1 < b < p − 1, and sends B = g^b mod p",
           "b = RandomInteger[{2, p - 2}];  B = PowerMod[g, b, p]")
    t.value("b (secret)", ex.b)
    t.value("B (sent)", ex.big_b)
    t.step("4. Each side combines its own secret with the other's public value",
           "PowerMod[B, a, p] and PowerMod[A, b, p]")
    t.value("Alice: B^a", ex.alice_secret)
    t.value("Bob:   A^b", ex.bob_secret)
    t.check(ex.alice_secret == ex.bob_secret, "the same secret K = g^(ab) mod p on both sides")

    alice_key, bob_key = diffie_hellman.aes_key(ex.alice_secret), diffie_hellman.aes_key(ex.bob_secret)
    t.step("5. The AES-256 key: SHA-256 of K (256 bytes) gives exactly 256 bits",
           'Hash[ByteArray[IntegerDigits[K, 256, 256]], "SHA256", "HexString"]')
    t.value("Alice's key", alice_key.hex().upper())
    t.value("Bob's key", bob_key.hex().upper())
    t.check(alice_key == bob_key and len(alice_key) * 8 == 256, "equal keys of 256 bits")

    iv = bytes(rng.getrandbits(8) for _ in range(16))
    demo = diffie_hellman.aes_demo(alice_key, bob_key, message, iv)
    if demo is not None:
        ciphertext, decrypted = demo
        t.step("6. Using the key: Alice encrypts with AES-256-CBC, Bob decrypts (openssl enc)")
        t.value("IV", iv.hex().upper())
        t.value("Alice sends", ciphertext.hex().upper())
        t.value("Bob reads", decrypted)
        t.check(decrypted == message, "Bob reads Alice's message")
    t.save("diffie_hellman")


def main():
    tasks = {"1": task_rsa, "2": task_elgamal, "3": task_diffie_hellman}
    try:
        while True:
            print(menu())
            option = ask("option", parse_menu_option, indent="", width=0)
            if option == "0":
                print("bye")
                return
            print()
            tasks[option]()
            print()
    except (EOFError, KeyboardInterrupt):
        print("\nbye")


if __name__ == "__main__":
    main()
