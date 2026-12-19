"""Escape untrusted text before it reaches a human terminal."""

import unicodedata


def sanitize_terminal_text(value: str) -> str:
    """Return a single-line representation without terminal control effects."""

    escaped: list[str] = []
    for character in value:
        code_point = ord(character)
        if character == "\n":
            escaped.append("\\n")
        elif character == "\r":
            escaped.append("\\r")
        elif character == "\t":
            escaped.append("\\t")
        elif code_point < 0x20 or 0x7F <= code_point <= 0x9F:
            escaped.append(f"\\x{code_point:02x}")
        elif 0xD800 <= code_point <= 0xDFFF:
            escaped.append(f"\\u{code_point:04x}")
        elif unicodedata.category(character) == "Cf":
            escaped.append(
                f"\\u{code_point:04x}"
                if code_point <= 0xFFFF
                else f"\\U{code_point:08x}"
            )
        else:
            escaped.append(character)
    return "".join(escaped)
