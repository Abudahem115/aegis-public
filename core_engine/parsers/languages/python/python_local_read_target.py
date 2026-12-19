"""Resolve a read of a conditionally bound name to one path for every program.

The other half of CWE-457. `('<local-read>', 'value')` is recorded at the span
of a name being read, and only for names this function binds somewhere inside a
branch, a loop or a `try` -- a read of a parameter, of an import, or of a name
bound unconditionally is not recorded and so is never a candidate.

The sink's single argument is the read itself. That is not the shape of the
other sinks, where an argument is a value handed to a call, and the reason is
that here the value *is* the position: what is dangerous about `return result`
is the reading of `result`, not what is done with it afterwards.
"""

from typing import Final

PYTHON_LOCAL_READ_HEAD: Final[str] = "<local-read>"
PYTHON_LOCAL_READ_TARGET: Final[tuple[str, ...]] = (
    PYTHON_LOCAL_READ_HEAD,
    "value",
)
