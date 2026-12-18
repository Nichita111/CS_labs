import unittest

from validation import parse_message


class TestMessage(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(parse_message("Rusnac Nichita"), "Rusnac Nichita")
        self.assertEqual(parse_message("  Rusnac Nichita  "), "Rusnac Nichita")
        self.assertEqual(parse_message("~" * 255), "~" * 255)

    def test_empty(self):
        for raw in ["", "   "]:
            with self.assertRaisesRegex(ValueError, "empty"):
                parse_message(raw)

    def test_not_ascii(self):
        for raw, expected in [("Rusnac Nichița", "'ț' at position 13"), ("Año", "'ñ' at position 2"),
                              ("tab\there", r"'\\t' at position 4")]:
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(ValueError, f"{expected} is not printable ASCII"):
                    parse_message(raw)

    def test_too_long(self):
        with self.assertRaisesRegex(ValueError, "256 characters; at most 255"):
            parse_message("x" * 256)


if __name__ == "__main__":
    unittest.main()
