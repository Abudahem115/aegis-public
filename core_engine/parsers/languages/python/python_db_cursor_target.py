"""Resolve a call on a proven database cursor to one path for every program.

`import os` followed by `os.system(...)` resolves to `('os', 'system')` in every
program that writes it, which is why a taint policy can name it. `cur.execute
(sql)` does not: the first segment is whatever the author called the local
variable, so the path would be program-specific and nothing could declare it as
a sink.

This resolves it. A call whose receiver is a name `python_cursor_names` proved
holds a cursor becomes `('<db-cursor>', 'execute')`, and every consumer of the
parser IR sees that one path. Doing it here rather than downstream is not a
preference: a recorded taint flow must name a call the parser saw **and** a
sink the policy declared, and those two contracts can only both hold if the
resolution happens before either of them looks.

The canonical head is `<db-cursor>`. The angle brackets are not decoration --
they make the path impossible to collide with a real Python name, so no program
can declare a variable that matches it by accident.
"""

from typing import Final

PYTHON_DB_CURSOR_HEAD: Final[str] = "<db-cursor>"
PYTHON_DB_CURSOR_EXECUTE_TARGET: Final[tuple[str, ...]] = (
    PYTHON_DB_CURSOR_HEAD,
    "execute",
)
_CURSOR_METHODS: Final[frozenset[str]] = frozenset({"execute"})


def python_db_cursor_target(
    target_path: tuple[str, ...] | None,
    cursor_names: frozenset[str],
) -> tuple[str, ...] | None:
    """Return the canonical cursor path, or the path exactly as it was."""

    if (
        target_path is None
        or len(target_path) != 2
        or target_path[1] not in _CURSOR_METHODS
        or target_path[0] not in cursor_names
    ):
        return target_path
    return (PYTHON_DB_CURSOR_HEAD, target_path[1])
