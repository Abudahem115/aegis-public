"""Resolve a string literal to one path so a policy can name it as a source.

Every other family in this engine has a source that is a call: the program asks
something outside itself for a value. A hard-coded credential is the opposite
-- the value is right there in the source text -- so there is no call to name
and no taint to follow unless the literal itself becomes one.

`('<string-literal>', 'value')` is that name. It is recorded only where a
literal can actually travel: as the whole right-hand side of an assignment, and
as the value of a keyword argument. A literal buried in an expression is not
recorded, because the taint model follows values through assignments and
arguments and there is nothing there for it to follow.
"""

from typing import Final

PYTHON_LITERAL_STRING_HEAD: Final[str] = "<string-literal>"
PYTHON_LITERAL_STRING_TARGET: Final[tuple[str, ...]] = (
    PYTHON_LITERAL_STRING_HEAD,
    "value",
)
