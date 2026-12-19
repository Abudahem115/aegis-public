"""Immutable context for SQL statement execution analysis.

A shell command and a Python expression each already have a context here,
because a neutralization claim only means something relative to the runtime
that interprets the string. SQL is a third such runtime and not a variant of
either: `shlex.quote` says nothing about a query, and neither does anything
that makes an expression safe to `eval`.

What makes a query safe is that the value never entered the statement text --
it went to the driver as a parameter, and the placeholder stayed a placeholder.
That is a property of the DB-API binding, so the profile names it.
"""

from dataclasses import dataclass

from ...parsers import LanguageId


@dataclass(frozen=True, slots=True)
class SqlExecutionContext:
    """Bind a SQL-injection claim to one explicit driver-binding profile."""

    context_schema_version: str
    context_id: str
    context_version: str
    language_id: LanguageId
    binding_profile: str
