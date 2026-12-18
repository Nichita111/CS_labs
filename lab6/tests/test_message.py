import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from message import LAB2_DIR, changed_copy, lab2_message, read_message_file

HAS_LAB2_DATA = (LAB2_DIR / "data" / "V19.txt").is_file()


class TestLab2Message(unittest.TestCase):
    @unittest.skipUnless(HAS_LAB2_DATA, "needs lab2/data/V19.txt (course material)")
    def test_same_as_lab2_full_output(self):
        full = subprocess.run([sys.executable, "attack.py", "--full"], cwd=LAB2_DIR,
                              capture_output=True, text=True, check=True).stdout
        message = lab2_message()
        self.assertEqual(message, full.strip())
        self.assertTrue(message.startswith("from these two fundamental principles"))

    def test_changed_copy_changes_one_letter(self):
        self.assertEqual(changed_copy("(1) abc"), ("(1) bbc", 4))
        self.assertEqual(changed_copy("Bob"), ("Cob", 0))


class TestMessageFile(unittest.TestCase):
    def test_reads_and_strips(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "m.txt"
            path.write_text("  hello\n\n", encoding="utf-8")
            self.assertEqual(read_message_file(str(path)), "hello")
            path.write_text("   ", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "is empty"):
                read_message_file(str(path))
            path.write_bytes(b"\xff\xfe\x00")
            with self.assertRaisesRegex(ValueError, "not a UTF-8"):
                read_message_file(str(path))
            with self.assertRaisesRegex(ValueError, "is not a file"):
                read_message_file(folder)


if __name__ == "__main__":
    unittest.main()
