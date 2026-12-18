"""The menu, driven with simulated keyboard input (the passphrases included)."""

import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import main
from pki import PkiError, find_openssl

try:
    OPENSSL = find_openssl()
except PkiError:
    OPENSSL = None

PASS = "test-pass-123"


@unittest.skipUnless(OPENSSL, "needs OpenSSL 3 or newer")
class TestCli(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.document = self.root / "doc.txt"
        self.document.write_text("hello\n")
        for patcher in (mock.patch.object(main, "DATA_DIR", self.root / "data"),
                        mock.patch.dict(os.environ, {"OPENSSL": OPENSSL})):
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_menu(self, *lines, secrets=()):
        output = io.StringIO()
        with mock.patch("builtins.input", side_effect=list(lines) + [EOFError]), \
                mock.patch.object(main, "read_secret", side_effect=list(secrets)), \
                redirect_stdout(output):
            main.main()
        return output.getvalue()

    def test_whole_story(self):
        doc = str(self.document)
        out = self.run_menu(
            "1",                                   # CA
            "2", "alice",                          # issue
            "5", "alice", doc,                     # sign
            "6", "alice", doc, "",                 # verify, default signature path
            "3", "alice", "1",                     # revoke
            "4",                                   # list
            "6", "alice", doc, "",                 # verify again
            "0",
            secrets=[PASS, PASS, PASS, PASS])
        self.assertIn("no CA yet: start with 1", out)
        self.assertIn("$ openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096", out)
        self.assertIn("valid             ", out)
        self.assertIn("(3650 days)", out)
        self.assertIn("(365 days)", out)
        self.assertIn("✓ certificate issued to alice", out)
        self.assertIn("✓ signed by alice with RSA-SHA256", out)
        self.assertIn("✓ VALID: alice signed", out)
        self.assertIn("✓ alice's certificate (serial 1000) is revoked (keyCompromise)", out)
        self.assertRegex(out, r"1000 +revoked +\d{4}-\d\d-\d\d +\d{4}-\d\d-\d\d +alice")
        self.assertIn("1. certificate    certificate revoked", out)
        self.assertIn("✗ NOT VALID", out)
        self.assertNotIn(PASS, out)  # passphrases are never printed

    def test_errors_are_shown_and_asked_again(self):
        out = self.run_menu(
            "9",
            "2",                                   # no CA yet
            "1",                                   # short passphrase, then a mismatch
            "2", "Al ice", "alice",                # bad name; then a wrong CA passphrase
            "5", "nobody", "alice", "missing.txt", str(self.document),
            "0",
            secrets=["short", PASS, "different", PASS, PASS, "wrong-pass", PASS])
        self.assertIn("✗ invalid option '9'", out)
        self.assertIn("✗ there is no CA yet; create it first (option 1).", out)
        self.assertIn("✗ the passphrase has 5 characters; use at least 8.", out)
        self.assertIn("✗ the two passphrases differ.", out)
        self.assertIn("✗ 'Al ice' is not a valid user name", out)
        self.assertIn("✗ wrong CA passphrase.", out)
        self.assertIn("✗ no certificate was issued to 'nobody'.", out)
        self.assertIn("✗ missing.txt does not exist.", out)
        self.assertIn("✓ signed by alice", out)


if __name__ == "__main__":
    unittest.main()
