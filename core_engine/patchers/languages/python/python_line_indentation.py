"""Read the indentation in front of a statement, when it is plain spaces."""

import re

_SPACES = re.compile(rb" *")


def python_line_indentation(content: bytes, start_byte: int) -> str | None:
    """Return the spaces before start_byte on its line, or None.

    None when anything else precedes the statement on its line, including a
    tab: a rewrite that adds indentation must not mix the two.
    """

    line_start = content.rfind(b"\n", 0, start_byte) + 1
    prefix = content[line_start:start_byte]
    if _SPACES.fullmatch(prefix) is None:
        return None
    return prefix.decode("ascii")
