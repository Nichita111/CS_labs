"""Parsers for the program's input. Each one returns a valid value or raises
ValueError with a message that says what is allowed."""

import re
from pathlib import Path

from pki import REASONS

NAME_PATTERN = re.compile(r"[a-z][a-z0-9_-]{1,31}")
MIN_PASSPHRASE = 8


def parse_user_name(raw):
    """2-32 characters: a letter, then letters, digits, '-' or '_'. It becomes the
    certificate's common name (CN) and a folder name, so nothing else is allowed."""
    name = raw.strip().lower()
    if not NAME_PATTERN.fullmatch(name):
        raise ValueError(f"{raw.strip()!r} is not a valid user name; use 2-32 characters: a letter, "
                         "then letters, digits, '-' or '_'.")
    return name


def parse_new_passphrase(raw):
    if len(raw) < MIN_PASSPHRASE:
        raise ValueError(f"the passphrase has {len(raw)} characters; use at least {MIN_PASSPHRASE}.")
    return raw


def parse_reason(raw):
    option = raw.strip()
    if option not in REASONS:
        raise ValueError(f"invalid reason {option!r}; choose 1, 2 or 3.")
    return REASONS[option][0]


def parse_existing_file(raw):
    """A path to a file that exists. Quotes around it (added when a file is
    dragged into the terminal) are removed."""
    text = raw.strip().strip("'\"")
    if not text:
        raise ValueError("type the path of a file, e.g. documents/contract.txt.")
    path = Path(text).expanduser()
    if not path.exists():
        raise ValueError(f"{text} does not exist.")
    if not path.is_file():
        raise ValueError(f"{text} is not a file.")
    return path
