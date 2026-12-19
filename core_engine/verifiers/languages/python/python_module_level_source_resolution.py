"""Stable result copied from one bounded module-level source lookup."""

from dataclasses import dataclass

from ....parsers import CallReference


@dataclass(frozen=True, slots=True)
class PythonModuleLevelSourceResolution:
    """Resolve one module-level binding without retaining Tree-sitter objects."""

    binding_id: str
    source_call: CallReference | None
    ambiguous: bool
