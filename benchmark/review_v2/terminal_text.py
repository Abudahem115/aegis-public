"""Render source and human text without interpreting terminal controls."""


def terminal_text(value: str) -> str:
    return "".join(
        char if char.isprintable() or char in "\n\t" else f"\\u{ord(char):04x}"
        for char in value
    )
