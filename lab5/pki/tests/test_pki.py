"""The PKI against the real openssl command, in a temporary folder."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import pki
from pki import Pki, PkiError

PASS = "test-pass-123"

try:
    OPENSSL = pki.find_openssl()
except PkiError:
    OPENSSL = None


def openssl(*args, cwd):
    return subprocess.run([OPENSSL, *map(str, args)], cwd=cwd, capture_output=True, text=True)


@unittest.skipUnless(OPENSSL, "needs OpenSSL 3 or newer")
class PkiTestCase(unittest.TestCase):
    """One CA for the whole class (a 4096-bit key takes a moment)."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.root = Path(cls.folder.name)
        cls.pki = Pki(cls.root / "data", openssl=OPENSSL)
        (cls.root / "data").mkdir()
        cls.ca = cls.pki.create_ca(PASS)
        cls.document = cls.root / "contract.txt"
        cls.document.write_text("The price is 500 MDL.\n")

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def data(self, path):
        return self.root / "data" / path


class TestCa(PkiTestCase):
    def test_requirements_of_the_lab(self):
        self.assertEqual(self.ca.key_bits, 4096)
        self.assertEqual(self.ca.days, 3650)
        self.assertEqual(self.ca.issuer, self.ca.subject)  # self-signed

    def test_it_is_a_ca_and_verifies_itself(self):
        text = openssl("x509", "-in", "ca/ca.crt", "-noout", "-text", cwd=self.data("")).stdout
        self.assertIn("CA:TRUE", text)
        self.assertIn("Certificate Sign, CRL Sign", text)
        result = openssl("verify", "-CAfile", "ca/ca.crt", "ca/ca.crt", cwd=self.data(""))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_private_key_is_encrypted_and_private(self):
        self.assertIn("ENCRYPTED PRIVATE KEY", self.data("ca/ca.key").read_text())
        if os.name == "posix":
            self.assertEqual(self.data("ca/ca.key").stat().st_mode & 0o777, 0o600)
        no_pass = openssl("pkey", "-in", "ca/ca.key", "-passin", "pass:", "-noout", cwd=self.data(""))
        self.assertNotEqual(no_pass.returncode, 0)

    def test_a_second_ca_is_refused(self):
        with self.assertRaisesRegex(PkiError, "already exists"):
            self.pki.create_ca(PASS)

    def test_crl_is_signed_by_the_ca(self):
        result = openssl("crl", "-in", "ca/crl.pem", "-CAfile", "ca/ca.crt", "-noout", cwd=self.data(""))
        self.assertEqual(result.returncode, 0, result.stderr)


class TestUsers(PkiTestCase):
    def test_issued_certificate(self):
        info = self.pki.issue("ana", PASS)
        self.assertEqual(info.key_bits, 2048)
        self.assertEqual(info.days, 365)
        self.assertEqual(info.issuer, self.ca.subject)
        self.assertTrue(info.subject.endswith("/CN=ana"))
        text = openssl("x509", "-in", "users/ana/ana.crt", "-noout", "-text", cwd=self.data("")).stdout
        self.assertIn("CA:FALSE", text)
        self.assertIn("Digital Signature", text)
        self.assertEqual(self.pki.check_certificate("ana"), (True, "OK"))
        self.assertEqual(self.pki.status("ana"), "valid")

    def test_serials_increase(self):
        first = self.pki.issue("serial-a", PASS).serial
        second = self.pki.issue("serial-b", PASS).serial
        self.assertEqual(int(second, 16), int(first, 16) + 1)

    def test_names_are_not_reused(self):
        self.pki.issue("dan", PASS)
        with self.assertRaisesRegex(PkiError, "never reused"):
            self.pki.issue("dan", PASS)

    def test_wrong_passphrase_leaves_nothing_behind(self):
        with self.assertRaisesRegex(PkiError, "wrong CA passphrase"):
            self.pki.issue("eve", "not-the-pass")
        self.assertFalse(self.data("users/eve").exists())
        self.assertIsNone(self.pki.status("eve"))

    def test_unknown_user(self):
        with self.assertRaisesRegex(PkiError, "no certificate was issued to 'nobody'"):
            self.pki.check_certificate("nobody")


class TestSignatures(PkiTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.pki.issue("alice", PASS)
        cls.pki.issue("bob", PASS)
        cls.signature = cls.pki.sign("alice", cls.document)

    def test_signature_file(self):
        self.assertEqual(self.signature, self.document.with_name("contract.txt.sig").resolve())
        self.assertEqual(self.signature.stat().st_size, 256)  # 2048 bits

    def test_valid_signature(self):
        result = self.pki.verify("alice", self.document, self.signature)
        self.assertTrue(result.ok)

    def test_changed_file_is_detected(self):
        changed = self.root / "changed.txt"
        changed.write_text("The price is 5000 MDL.\n")
        result = self.pki.verify("alice", changed, self.signature)
        self.assertTrue(result.certificate_ok)
        self.assertFalse(result.signature_ok)
        self.assertFalse(result.ok)

    def test_wrong_signer_is_detected(self):
        result = self.pki.verify("bob", self.document, self.signature)
        self.assertFalse(result.signature_ok)

    def test_openssl_alone_agrees(self):
        """The same check without the program: the public key from the certificate."""
        openssl("x509", "-in", "users/alice/alice.crt", "-pubkey", "-noout", "-out", "../alice.pub",
                cwd=self.data(""))
        result = openssl("dgst", "-sha256", "-verify", "alice.pub", "-signature", "contract.txt.sig",
                         "contract.txt", cwd=self.root)
        self.assertIn("Verified OK", result.stdout)


class TestRevocation(PkiTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.pki.issue("carol", PASS)
        cls.signature = cls.pki.sign("carol", cls.document)
        cls.pki.revoke("carol", PASS, "keyCompromise")

    def test_index_and_crl(self):
        entry = next(e for e in self.pki.certificates() if e.name == "carol")
        self.assertEqual((entry.status, entry.reason), ("revoked", "keyCompromise"))
        crl = openssl("crl", "-in", "ca/crl.pem", "-noout", "-text", cwd=self.data("")).stdout
        self.assertIn(f"Serial Number: {entry.serial}", crl)
        self.assertIn("Key Compromise", crl)

    def test_certificate_check_fails(self):
        self.assertEqual(self.pki.check_certificate("carol"), (False, "certificate revoked"))

    def test_old_signatures_are_no_longer_trusted(self):
        result = self.pki.verify("carol", self.document, self.signature)
        self.assertTrue(result.signature_ok)  # the mathematics still holds ...
        self.assertFalse(result.ok)           # ... but the key may no longer be trusted

    def test_revoked_user_cannot_sign(self):
        with self.assertRaisesRegex(PkiError, "may not sign.*certificate revoked"):
            self.pki.sign("carol", self.document)

    def test_revoking_twice(self):
        with self.assertRaisesRegex(PkiError, "already revoked"):
            self.pki.revoke("carol", PASS)


class TestDates(unittest.TestCase):
    def test_conversions(self):
        self.assertEqual(pki._openssl_date("Nov  7 21:30:00 2036 GMT"), "2036-11-07")
        self.assertEqual(pki._index_date("271127213000Z"), "2027-11-27")
        self.assertEqual(pki._index_date("20551127213000Z"), "2055-11-27")
        self.assertEqual(pki._days_between("2026-11-27", "2036-11-24"), 3650)


if __name__ == "__main__":
    unittest.main()
