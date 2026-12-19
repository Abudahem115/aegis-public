"""Immutable context for a directory the import system will search.

The seventh reader, and the one whose consequence is heaviest. A filesystem
resolves a path and hands back bytes; the import system resolves a path,
finds a module there, and **runs it**. So a directory an attacker controls on
`sys.path` is not a disclosure problem -- it is arbitrary code execution the
next time any name it can shadow is imported.

Nothing escapes a directory safely, for the same reason nothing escapes a path
safely: quoting a directory name does not stop it from being searched. What
makes an entry safe is that the program chose it, which is a property of where
the value came from rather than of its text.
"""

from dataclasses import dataclass

from ...parsers import LanguageId


@dataclass(frozen=True, slots=True)
class ImportSearchPathContext:
    """Bind a search-path claim to one explicit resolution profile."""

    context_schema_version: str
    context_id: str
    context_version: str
    language_id: LanguageId
    resolution_profile: str
