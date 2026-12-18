"""The menu, driven with simulated keyboard input."""

import io
import random
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import main
from number_theory import P_2048


def run(*lines, seed=19):
    output = io.StringIO()
    keyboard = list(lines) + [EOFError]
    with mock.patch("builtins.input", side_effect=keyboard), redirect_stdout(output), \
            mock.patch.object(main, "SYSTEM_RANDOM", random.Random(seed)):
        main.main()
    return output.getvalue()


class TestCli(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.results = Path(folder.name)
        patcher = mock.patch.object(main, "RESULTS_DIR", self.results)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_rsa(self):
        out = run("1", "Rusnac Nichita", "0")
        self.assertIn('Wolfram: FromDigits["5275736E6163204E696368697461", 16]', out)
        self.assertIn("m               1672463006731473618969817718027361", out)
        self.assertIn("(617 digits, 2048 bits)", out)  # n
        self.assertIn("✓ e·d mod φ(n) = 1", out)
        self.assertIn("as text         Rusnac Nichita", out)
        self.assertIn("✓ m' = m", out)
        saved = (self.results / "rsa.txt").read_text()
        self.assertNotIn("…", saved)  # the file has every digit
        n = int(saved.split("   n = ")[1].split()[0])
        self.assertEqual(n.bit_length(), 2048)

    def test_elgamal(self):
        out = run("2", "Rusnac Nichita", "0")
        self.assertIn("✓ s = y^k mod p", out)
        self.assertIn("as text         Rusnac Nichita", out)
        saved = (self.results / "elgamal.txt").read_text()
        self.assertIn(f"   p = {P_2048}", saved)

    def test_diffie_hellman(self):
        out = run("3", "Rusnac Nichita", "0")
        self.assertIn("✓ the same secret K = g^(ab) mod p on both sides", out)
        self.assertIn("✓ equal keys of 256 bits", out)
        self.assertTrue((self.results / "diffie_hellman.txt").exists())

    def test_invalid_input_is_asked_again(self):
        out = run("4", "1", "Nichița", "", "Rusnac Nichita", "0")
        self.assertIn("✗ invalid option '4'", out)
        self.assertIn("✗ 'ț' at position 6 is not printable ASCII", out)
        self.assertIn("✗ the message is empty", out)
        self.assertIn("✓ m' = m", out)

    def test_end_of_input_exits(self):
        self.assertTrue(run().endswith("bye\n"))


if __name__ == "__main__":
    unittest.main()
