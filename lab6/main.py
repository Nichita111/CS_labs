"""Interactive console program for Laboratory Work No. 6: digital signatures
on the message of Lab 2.

    task 2: RSA signature (n of 3072 bits) with the hash Whirlpool
    task 3: ElGamal signature (the lab's 2048-bit p, g = 2) with RIPEMD-320

My number in the group list is k = 19, so both hashes are number
i = (19 mod 24) + 1 = 20 of their lists. The numbers have hundreds of digits,
so the screen shows their first and last digits; every value is saved in full
to results/<task>.txt.
"""

import os
import sys
from datetime import datetime
from pathlib import Path

import signatures as sig
from hashes import ripemd320, whirlpool
from message import changed_copy, lab2_message, read_message_file
from number_theory import G, P_2048, SYSTEM_RANDOM

USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ
LABEL_WIDTH = 15
INDENT = "  "
SHOWN_DIGITS = 16
HEX_LINE = 64
RESULTS_DIR = Path(__file__).resolve().parent / "results"
STUDENT_NUMBER = 19
HASH_INDEX = STUDENT_NUMBER % 24 + 1  # 20 in both lists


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
    text = str(number)
    if len(text) <= 2 * SHOWN_DIGITS + 8:
        return text
    return f"{text[:SHOWN_DIGITS]}…{text[-SHOWN_DIGITS:]}  {dim(f'({len(text)} digits, {number.bit_length()} bits)')}"


def preview(text, length=48):
    one_line = " ".join(text.split())
    return one_line if len(one_line) <= length else one_line[:length] + "…"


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

    def note(self, text):
        print(f"{INDENT}   {dim(text)}")
        self.lines.append(f"   ({text})")

    def value(self, label, value):
        if isinstance(value, int):
            print(f"{INDENT}   {label.ljust(LABEL_WIDTH)} {short(value)}")
        else:
            is_hex = len(value) > HEX_LINE and all(c in "0123456789ABCDEF" for c in value)
            parts = [value[i:i + HEX_LINE] for i in range(0, len(value), HEX_LINE)] if is_hex else [value]
            print(f"{INDENT}   {label.ljust(LABEL_WIDTH)} {parts[0]}")
            for part in parts[1:]:
                print(f"{INDENT}   {'':{LABEL_WIDTH}} {part}")
        self.lines.append(f"   {label} = {value}")

    def check(self, passed, text, expected=True):
        good = passed == expected
        mark = "✓" if good else "✗"
        print(f"{INDENT}   {green(f'{mark} {text}') if good else red(f'{mark} {text}')}")
        self.lines.append(f"   {mark if good else '✗ FAILED:'} {text}")

    def save(self, name):
        RESULTS_DIR.mkdir(exist_ok=True)
        path = RESULTS_DIR / f"{name}.txt"
        path.write_text("\n".join(self.lines) + "\n", encoding="utf-8")
        print()
        print(dim(f"{INDENT}All values in full: results/{path.name}"))


def menu():
    return "\n".join([
        bold("Digital signatures · the message of Lab 2"),
        dim(f"  k = {STUDENT_NUMBER}, so hash number i = (k mod 24) + 1 = {HASH_INDEX} in both lists"),
        "",
        "  1  RSA signature, n of 3072 bits, hash Whirlpool        (task 2)",
        "  2  ElGamal signature, p of 2048 bits, hash RIPEMD-320   (task 3)",
        "  0  Exit",
        "",
    ])


def ask(label, parser, indent=INDENT, width=LABEL_WIDTH + 3):
    prompt = f"{indent}{label.ljust(width)} {cyan('›')} "
    while True:
        raw = input(prompt)
        try:
            return parser(raw)
        except ValueError as exc:
            print(red(f"{INDENT}✗ {exc} Try again."))


def parse_menu_option(raw):
    option = raw.strip()
    if option not in ("0", "1", "2"):
        raise ValueError(f"invalid option {option!r}; choose 1, 2 or 0.")
    return option


def parse_message_source(raw):
    """Enter: the message of Lab 2; otherwise the path of a text file."""
    if not raw.strip():
        return "the plaintext of Lab 2 (variant 19)", lab2_message()
    return raw.strip(), read_message_file(raw)


def ask_message():
    """Enter: the message of Lab 2; or the path of another text file."""
    return ask("file (Enter=Lab 2)", parse_message_source)


def show_message(t, source, text):
    t.step("1. The message m")
    t.value("source", f"{source}, {len(text)} characters ({len(text.encode('utf-8'))} bytes)")
    t.value("starts with", preview(text))


def hashed(t, number, name, function, text, note):
    digest = function(text.encode("utf-8"))
    t.step(f"{number}. The hash: {name}(m), {len(digest) * 8} bits, as a decimal number",
           'h = FromDigits[hex, 16], the hex string in quotes')
    t.note(note)
    t.value("hex", digest.hex().upper())
    h = int.from_bytes(digest, "big")
    t.value("h", h)
    return h


def task_rsa(rng=None):
    print(bold("RSA signature with Whirlpool"))
    source, text = ask_message()
    rng = rng or SYSTEM_RANDOM
    t = Transcript("RSA signature with Whirlpool (task 2)")
    show_message(t, source, text)
    h = hashed(t, 2, "Whirlpool", whirlpool, text,
               "Wolfram has no Whirlpool: hashes.py computes it (the same as openssl dgst -whirlpool)")

    keys = sig.rsa_keys(rng=rng)
    t.step("3. Keys: two random primes of 1536 bits, so n = p·q has 3072 bits",
           "p = RandomPrime[{3*2^1534, 2^1536 - 1}];  n = p*q;  phi = (p - 1)*(q - 1)")
    t.value("p", keys.p)
    t.value("q", keys.q)
    t.value("n", keys.n)
    t.value("e", keys.e)
    t.value("d = e⁻¹ mod φ", keys.d)
    t.check(keys.e * keys.d % keys.phi == 1, "e·d mod φ(n) = 1; public key (n, e), private key (n, d)")

    s = sig.rsa_sign(h, keys)
    t.step("4. Signing with the private key: s = h^d mod n", "s = PowerMod[h, d, n]")
    t.value("s", s)

    v = pow(s, keys.e, keys.n)
    t.step("5. Verifying with the public key: s^e mod n must equal h", "PowerMod[s, e, n] == h")
    t.value("s^e mod n", v)
    t.check(sig.rsa_verify(h, s, keys.n, keys.e), "s^e mod n = h: the signature is VALID")

    changed, index = changed_copy(text)
    h2 = int.from_bytes(whirlpool(changed.encode("utf-8")), "big")
    t.step(f"6. The same signature on a changed message (character {index + 1} replaced)")
    t.value("m'", preview(changed))
    t.value("h'", h2)
    t.check(sig.rsa_verify(h2, s, keys.n, keys.e), "s^e mod n ≠ h': REJECTED, as it should be",
            expected=False)
    t.save("rsa_whirlpool")


def task_elgamal(rng=None):
    print(bold("ElGamal signature with RIPEMD-320"))
    source, text = ask_message()
    rng = rng or SYSTEM_RANDOM
    t = Transcript("ElGamal signature with RIPEMD-320 (task 3)")
    show_message(t, source, text)
    h = hashed(t, 2, "RIPEMD-320", ripemd320, text,
               "Wolfram has RIPEMD-160 but not RIPEMD-320: hashes.py computes it")

    t.step("3. The public parameters from the lab: the 2048-bit prime p and the generator g")
    t.value("p", P_2048)
    t.value("g", G)
    keys = sig.elgamal_keys(rng=rng)
    t.step("4. Keys: a random private x, 1 < x < p − 1, and the public y = g^x mod p",
           "x = RandomInteger[{2, p - 2}];  y = PowerMod[g, x, p]")
    t.value("x", keys.x)
    t.value("y", keys.y)

    signature = sig.elgamal_sign(h, keys, rng=rng)
    t.step("5. Signing: a one-time k with gcd(k, p − 1) = 1, r = g^k mod p, s = (h − x·r)·k⁻¹ mod (p − 1)",
           "r = PowerMod[g, k, p];  s = Mod[(h - x*r)*PowerMod[k, -1, p - 1], p - 1]")
    t.value("k", signature.k)
    t.value("k⁻¹ mod (p−1)", signature.k_inverse)
    t.value("r", signature.r)
    t.value("s", signature.s)

    valid, left, right = sig.elgamal_verify(h, signature.r, signature.s, keys.p, keys.g, keys.y)
    t.step("6. Verifying with y: y^r · r^s mod p must equal g^h mod p",
           "Mod[PowerMod[y, r, p]*PowerMod[r, s, p], p] == PowerMod[g, h, p]")
    t.value("y^r·r^s mod p", left)
    t.value("g^h mod p", right)
    t.check(valid, "both sides are equal: the signature is VALID")

    changed, index = changed_copy(text)
    h2 = int.from_bytes(ripemd320(changed.encode("utf-8")), "big")
    valid2, _, right2 = sig.elgamal_verify(h2, signature.r, signature.s, keys.p, keys.g, keys.y)
    t.step(f"7. The same signature on a changed message (character {index + 1} replaced)")
    t.value("m'", preview(changed))
    t.value("h'", h2)
    t.value("g^h' mod p", right2)
    t.check(valid2, "g^h' differs from y^r·r^s: REJECTED, as it should be", expected=False)
    t.save("elgamal_ripemd320")


def main():
    tasks = {"1": task_rsa, "2": task_elgamal}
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
