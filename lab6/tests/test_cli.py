"""The menu, driven with simulated keyboard input."""

import io
import random
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import main
from message import LAB2_DIR

HAS_LAB2_DATA = (LAB2_DIR / "data" / "V19.txt").is_file()


def run(*lines, seed=19):
    output = io.StringIO()
    with mock.patch("builtins.input", side_effect=list(lines) + [EOFError]), redirect_stdout(output), \
            mock.patch.object(main, "SYSTEM_RANDOM", random.Random(seed)):
        main.main()
    return output.getvalue()


class TestCli(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.message = self.folder / "message.txt"
        self.message.write_text("The quick brown fox jumps over the lazy dog\n", encoding="utf-8")
        patcher = mock.patch.object(main, "RESULTS_DIR", self.folder / "results")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_rsa(self):
        out = run("1", str(self.message), "0")
        self.assertIn("i = (k mod 24) + 1 = 20", out)
        self.assertIn("2. The hash: Whirlpool(m), 512 bits", out)
        # Whirlpool of the pangram, from the ISO document.
        self.assertIn("B97DE512E91E3828B40D2B0FDCE9CEB3C4A71F9BEA8D88E75C4FA854DF36725F", out)
        self.assertIn("(925 digits, 3072 bits)", out)  # n
        self.assertIn("✓ s^e mod n = h: the signature is VALID", out)
        self.assertIn("✓ s^e mod n ≠ h': REJECTED", out)
        saved = (self.folder / "results" / "rsa_whirlpool.txt").read_text()
        self.assertNotIn("…", saved.split("starts with")[1].split("\n", 1)[1])  # numbers in full

    def test_elgamal(self):
        out = run("2", str(self.message), "0")
        self.assertIn("2. The hash: RIPEMD-320(m), 320 bits", out)
        self.assertIn("✓ both sides are equal: the signature is VALID", out)
        self.assertIn("✓ g^h' differs from y^r·r^s: REJECTED", out)
        self.assertTrue((self.folder / "results" / "elgamal_ripemd320.txt").exists())

    @unittest.skipUnless(HAS_LAB2_DATA, "needs lab2/data/V19.txt (course material)")
    def test_enter_signs_the_lab2_message(self):
        out = run("1", "", "0")
        self.assertIn("the plaintext of Lab 2 (variant 19)", out)
        self.assertIn("3940 characters", out)
        self.assertIn("7B7887B1A530A7E3D9CB", out)  # Whirlpool of m, the same as openssl

    def test_invalid_input(self):
        out = run("3", "2", str(self.folder / "missing.txt"), str(self.message), "0")
        self.assertIn("✗ invalid option '3'", out)
        self.assertIn("missing.txt is not a file.", out)
        self.assertIn("signature is VALID", out)


if __name__ == "__main__":
    unittest.main()
