"""Native-free result of a bounded Python command-expression walk."""

from dataclasses import dataclass

from .python_command_fragment import PythonCommandFragment


@dataclass(frozen=True, slots=True)
class PythonCommandExpressionAnalysis:
    """Expose either complete copied fragments or explicit uncertainty."""

    fragments: tuple[PythonCommandFragment, ...]
    unsupported_reasons: tuple[str, ...]
