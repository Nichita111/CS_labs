"""Parsers for the program's input. Each one returns a valid value or raises
ValueError with a message that says what is allowed."""

MAX_LENGTH = 255  # 255 ASCII characters = 2040 bits, below both 2048-bit moduli
FIRST_ASCII, LAST_ASCII = 32, 126


def parse_message(raw):
    """Printable ASCII text, as the lab encodes each character by its ASCII code."""
    text = raw.strip()
    if not text:
        raise ValueError("the message is empty; type at least one character.")
    for position, char in enumerate(text, start=1):
        if not FIRST_ASCII <= ord(char) <= LAST_ASCII:
            raise ValueError(f"{char!r} at position {position} is not printable ASCII; use Latin "
                             "letters, digits, punctuation or spaces (codes 32-126).")
    if len(text) > MAX_LENGTH:
        raise ValueError(f"{len(text)} characters; at most {MAX_LENGTH} fit below a 2048-bit modulus.")
    return text
