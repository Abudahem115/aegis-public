"""Immutable context for Python dynamic-code execution analysis."""

from dataclasses import dataclass

from ...parsers import LanguageId


@dataclass(frozen=True, slots=True)
class CodeExecutionContext:
    """Bind a code-injection claim to one explicit runtime semantics profile."""

    context_schema_version: str
    context_id: str
    context_version: str
    language_id: LanguageId
    runtime_profile: str
