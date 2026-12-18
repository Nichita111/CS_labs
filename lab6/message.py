"""The message m of the lab: the plaintext recovered in Lab 2 (variant 19).

It is rebuilt from Lab 2's ciphertext and key, exactly as
`python3 ../lab2/attack.py --full` prints it, without the blank lines and
spaces around it. The hash is taken of its UTF-8 bytes (here plain ASCII).
The ciphertext is course material and stays out of the repository, so
lab2/data/V19.txt must exist (see Lab 2's README).
"""

import importlib.util
import sys
from pathlib import Path

LAB2_DIR = Path(__file__).resolve().parent.parent / "lab2"


def lab2_message():
    """The decrypted Lab 2 message, or a ValueError saying what is missing."""
    ciphertext = LAB2_DIR / "data" / "V19.txt"
    if not ciphertext.is_file():
        raise ValueError(f"{ciphertext} is missing; create it with Lab 2's extract_variant.py.")
    sys.path.insert(0, str(LAB2_DIR))
    try:
        attack = _load("lab2_attack", LAB2_DIR / "attack.py")
        from cryptanalysis import apply_key  # Lab 2's module, found through sys.path
    finally:
        sys.path.remove(str(LAB2_DIR))
    return apply_key(ciphertext.read_text(encoding="utf-8"), attack.build_key()).strip()


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_message_file(raw):
    """Any other text file can be signed too; it is read as UTF-8 and stripped."""
    path = Path(raw.strip().strip("'\"")).expanduser()
    if not path.is_file():
        raise ValueError(f"{raw.strip()} is not a file.")
    try:
        text = path.read_text(encoding="utf-8").strip()
    except UnicodeDecodeError:
        raise ValueError(f"{raw.strip()} is not a UTF-8 text file.") from None
    if not text:
        raise ValueError(f"{raw.strip()} is empty.")
    return text


def changed_copy(text):
    """The message with one letter changed, to show that the signature breaks."""
    for index, char in enumerate(text):
        if char.isalpha():
            replacement = "b" if char.lower() != "b" else "c"
            replacement = replacement.upper() if char.isupper() else replacement
            return text[:index] + replacement + text[index + 1:], index
    raise ValueError("the message has no letter to change")
