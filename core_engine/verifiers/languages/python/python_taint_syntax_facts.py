"""Copied syntax facts that own no native Tree-sitter objects."""

from dataclasses import dataclass

from .python_taint_assignment import PythonTaintAssignment
from .python_taint_call_arguments import PythonTaintCallArguments


@dataclass(frozen=True, slots=True)
class PythonTaintSyntaxFacts:
    """Relevant calls and assignments copied during one live tree session."""

    calls: tuple[PythonTaintCallArguments, ...]
    assignments: tuple[PythonTaintAssignment, ...]
