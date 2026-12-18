import tempfile
import unittest
from pathlib import Path

from validation import parse_existing_file, parse_new_passphrase, parse_reason, parse_user_name


class TestUserName(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(parse_user_name("alice"), "alice")
        self.assertEqual(parse_user_name("  Bob-2 "), "bob-2")
        self.assertEqual(parse_user_name("a_" + "x" * 30), "a_" + "x" * 30)

    def test_invalid(self):
        for raw in ["", "a", "1alice", "al ice", "alice!", "ana/../x", "x" * 33, "ăna"]:
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(ValueError, "not a valid user name"):
                    parse_user_name(raw)


class TestPassphrase(unittest.TestCase):
    def test_length(self):
        self.assertEqual(parse_new_passphrase("12345678"), "12345678")
        with self.assertRaisesRegex(ValueError, "has 7 characters; use at least 8"):
            parse_new_passphrase("1234567")


class TestReason(unittest.TestCase):
    def test_options(self):
        self.assertEqual(parse_reason("1"), "keyCompromise")
        self.assertEqual(parse_reason(" 3 "), "cessationOfOperation")
        with self.assertRaisesRegex(ValueError, "choose 1, 2 or 3"):
            parse_reason("4")


class TestFile(unittest.TestCase):
    def test_existing_file_with_quotes(self):
        with tempfile.NamedTemporaryFile() as file:
            self.assertEqual(parse_existing_file(f"'{file.name}'"), Path(file.name))

    def test_missing_folder_and_empty(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(ValueError, "is not a file"):
                parse_existing_file(folder)
            with self.assertRaisesRegex(ValueError, "does not exist"):
                parse_existing_file(folder + "/missing.txt")
        with self.assertRaisesRegex(ValueError, "type the path"):
            parse_existing_file("  ")


if __name__ == "__main__":
    unittest.main()
