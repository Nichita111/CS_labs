"""Interactive console program for Laboratory Work No. 5, part 2: an internal
PKI with OpenSSL (a root CA, issuing and revoking user certificates, RSA
signatures on files). Every openssl command is shown as it runs."""

import getpass
import os
import shlex
import sys
from pathlib import Path

from pki import (CA_KEY_BITS, CRL_DAYS, DIGEST, REASONS, Pki,
                 PkiError)
from validation import parse_existing_file, parse_new_passphrase, parse_reason, parse_user_name

USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ
LABEL_WIDTH = 15
INDENT = "  "
COMMAND_WIDTH = 104
DATA_DIR = Path(os.environ.get("PKI_DATA", Path(__file__).resolve().parent / "data"))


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


def print_command(command):
    """`$ openssl ...` in grey, wrapped between arguments with a trailing backslash."""
    tokens = [shlex.quote(token) for token in shlex.split(command)]
    words = []  # an option stays on the same line as its value
    for token in tokens:
        if words and words[-1].startswith("-") and " " not in words[-1] and not token.startswith("-"):
            words[-1] += " " + token
        else:
            words.append(token)
    lines, line = [], "$"
    for word in words:
        if len(line) + 1 + len(word) > COMMAND_WIDTH:
            lines.append(line + " \\")
            line = "   "
        line += " " + word
    lines.append(line)
    for text in lines:
        print(dim(f"{INDENT}{text}"))


def show(label, value):
    print(f"{INDENT}{label.ljust(LABEL_WIDTH)}   {value}")


def ok(text):
    print(green(f"{INDENT}✓ {text}"))


def fail(text):
    print(red(f"{INDENT}✗ {text}"))


def read_secret(prompt):
    """Typed without echo (replaced by a stub in the tests)."""
    return getpass.getpass(prompt)


def ask(label, parser, indent=INDENT, width=LABEL_WIDTH, secret=False):
    """Ask until `parser` accepts the input; show its error message otherwise."""
    prompt = f"{indent}{label.ljust(width)} {cyan('›')} "
    while True:
        raw = read_secret(prompt) if secret else input(prompt)
        try:
            return parser(raw)
        except ValueError as exc:
            fail(f"{exc} Try again.")


def short_path(path):
    try:
        return os.path.relpath(path)
    except ValueError:
        return str(path)


class App:
    def __init__(self, root=None):
        root = Path(root or DATA_DIR)
        root.mkdir(parents=True, exist_ok=True)
        self.pki = Pki(root, log=print_command)       # shows its commands
        self.quiet = Pki(root, openssl=self.pki.openssl)  # for lookups and checks

    # --- prompts that need the PKI ------------------------------------

    def ask_user(self, label="user name", must_exist=True):
        def parser(raw):
            name = parse_user_name(raw)
            if must_exist and not self.quiet.user_exists(name):
                raise ValueError(f"no certificate was issued to {name!r}.")
            return name
        return ask(label, parser)

    def ask_ca_passphrase(self):
        def parser(raw):
            try:
                self.quiet.check_passphrase(raw)
            except PkiError as exc:
                raise ValueError(str(exc)) from None
            return raw
        return ask("CA passphrase", parser, secret=True)

    def show_certificate(self, info, key_note):
        show("subject", info.subject)
        show("issuer", "the same: self-signed" if info.issuer == info.subject else info.issuer)
        show("key", f"RSA {info.key_bits} bits{key_note}")
        show("valid", f"{info.not_before} → {info.not_after}  ({info.days} days)")
        show("serial", info.serial)

    # --- the menu -----------------------------------------------------

    def menu(self):
        if self.quiet.ca_exists():
            ca = self.quiet.describe(self.quiet.ca_cert)
            state = dim(f"  CA: {ca.subject.rsplit('CN=', 1)[-1]}, valid until {ca.not_after}")
        else:
            state = dim("  no CA yet: start with 1")
        return "\n".join([
            bold("PKI · an internal certificate authority with OpenSSL"),
            state,
            "",
            "  1  Create the CA                  4  List the certificates",
            "  2  Issue a user's certificate     5  Sign a file",
            "  3  Revoke a user's certificate    6  Verify a signature",
            "  0  Exit",
            "",
        ])

    def create_ca(self):
        print(bold("Create the CA"))
        if self.quiet.ca_exists():
            raise PkiError(f"a CA already exists in {short_path(self.pki.root)}/; "
                           "delete that folder to start over.")
        while True:
            passphrase = ask("CA passphrase", parse_new_passphrase, secret=True)
            if ask("repeat it", lambda raw: raw, secret=True) == passphrase:
                break
            fail("the two passphrases differ. Try again.")
        print()
        print(dim(f"{INDENT}generating a {CA_KEY_BITS}-bit RSA key can take a few seconds…"))
        info = self.pki.create_ca(passphrase)
        print()
        self.show_certificate(info, ", encrypted with AES-256 (ca/ca.key)")
        ok(f"CA created in {short_path(self.pki.root)}/; its certificate is ca/ca.crt")

    def issue(self):
        print(bold("Issue a certificate"))
        self.quiet.require_ca()
        name = self.ask_user(must_exist=False)
        if self.quiet.user_exists(name) or (self.quiet.root / "users" / name).exists():
            raise PkiError(f"{name!r} already has a certificate; names are never reused, choose another.")
        passphrase = self.ask_ca_passphrase()
        print()
        info = self.pki.issue(name, passphrase)
        print()
        self.show_certificate(info, f" (users/{name}/{name}.key, private)")
        ok(f"certificate issued to {name}: users/{name}/{name}.crt")

    def revoke(self):
        print(bold("Revoke a certificate"))
        self.quiet.require_ca()
        name = self.ask_user()
        if self.quiet.status(name) == "revoked":
            raise PkiError(f"{name!r}'s certificate is already revoked.")
        print(dim(f"{INDENT}reasons: " + " · ".join(f"{k} {text}" for k, (_, text) in REASONS.items())))
        reason = ask("reason (1-3)", parse_reason)
        passphrase = self.ask_ca_passphrase()
        print()
        self.pki.revoke(name, passphrase, reason)
        serial = next(e.serial for e in self.quiet.certificates() if e.name == name)
        print()
        ok(f"{name}'s certificate (serial {serial}) is revoked ({reason}); the new CRL lists it")

    def list_certificates(self):
        print(bold("Certificates issued by the CA") + dim("  (ca/index.txt)"))
        entries = self.quiet.certificates()
        if not entries:
            print(dim(f"{INDENT}none yet"))
            return
        print(dim(f"{INDENT}{'serial':<8} {'status':<9} {'valid until':<12} {'revoked on':<12} subject"))
        for entry in entries:
            status = entry.status.ljust(9)
            status = green(status) if entry.status == "valid" else red(status)
            reason = f"  ({entry.reason})" if entry.reason else ""
            print(f"{INDENT}{entry.serial:<8} {status} {entry.expires:<12} {entry.revoked or '-':<12} "
                  f"{entry.name}{dim(reason)}")
        revoked = sum(entry.status == "revoked" for entry in entries)
        print(dim(f"{INDENT}the CRL (ca/crl.pem) lists {revoked} revoked; it is valid {CRL_DAYS} days "
                  "and is signed again after every change"))

    def sign(self):
        print(bold("Sign a file"))
        self.quiet.require_ca()
        name = self.ask_user("signer")
        file = ask("file", parse_existing_file)
        print()
        signature = self.pki.sign(name, file)
        print()
        size = signature.stat().st_size
        ok(f"signed by {name} with RSA-{DIGEST.upper()}: {short_path(signature)} ({size} bytes)")

    def verify(self):
        print(bold("Verify a signature"))
        self.quiet.require_ca()
        name = self.ask_user("signer")
        file = ask("file", parse_existing_file)
        default = Path(f"{file}.sig")
        signature = ask(f"signature", lambda raw: parse_existing_file(raw) if raw.strip() else
                        parse_existing_file(str(default)))
        print()
        result = self.pki.verify(name, file, signature)
        print()
        if result.certificate_ok:
            show("1. certificate", green("OK") + f": issued by the CA, in date, not on the CRL")
        else:
            show("1. certificate", red(result.certificate_message))
        if result.signature_ok:
            show("2. signature", green("OK") + f": the file and {name}'s public key match it")
        else:
            show("2. signature", red("does not match") + ": the file was changed or someone else signed it")
        if result.ok:
            ok(f"VALID: {name} signed {short_path(file)}")
        else:
            fail(f"NOT VALID: {short_path(file)} cannot be trusted as signed by {name}")


def parse_menu_option(raw):
    option = raw.strip()
    if option not in ("0", "1", "2", "3", "4", "5", "6"):
        raise ValueError(f"invalid option {option!r}; choose 1-6 or 0.")
    return option


def main():
    try:
        app = App()
    except PkiError as exc:
        fail(str(exc))
        return
    actions = {"1": app.create_ca, "2": app.issue, "3": app.revoke, "4": app.list_certificates,
               "5": app.sign, "6": app.verify}
    try:
        while True:
            print(app.menu())
            option = ask("option", parse_menu_option, indent="", width=0)
            if option == "0":
                print("bye")
                return
            print()
            try:
                actions[option]()
            except PkiError as exc:
                fail(str(exc))
            print()
    except (EOFError, KeyboardInterrupt):
        print("\nbye")


if __name__ == "__main__":
    main()
