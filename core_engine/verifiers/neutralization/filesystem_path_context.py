"""Immutable context for filesystem path-resolution analysis.

A shell, a Python interpreter and a database driver each get a context here
because a neutralization claim only means something relative to whatever reads
the string. The filesystem is the fourth reader, and it is unlike the other
three: nothing *escapes* a path safely. `shlex.quote` has no analogue --
quoting a filename does not stop `..` from meaning the parent directory.

What makes a path safe is containment: after resolution, it is still under a
directory the program chose. That is a property of how paths resolve, so the
profile names the resolution rules rather than an escaping function.
"""

from dataclasses import dataclass

from ...parsers import LanguageId


@dataclass(frozen=True, slots=True)
class FilesystemPathContext:
    """Bind a path-traversal claim to one explicit resolution profile."""

    context_schema_version: str
    context_id: str
    context_version: str
    language_id: LanguageId
    resolution_profile: str
