"""Copied fragment from one analyzed Python command expression."""

from dataclasses import dataclass

from ....parsers import SourceSpan
from ...neutralization import NeutralizationEvidence
from .python_command_fragment_kind import PythonCommandFragmentKind


@dataclass(frozen=True, slots=True)
class PythonCommandFragment:
    """Represent static text or tracked taint after syntax normalization."""

    kind: PythonCommandFragmentKind
    static_text: str | None
    source_spans: tuple[SourceSpan, ...]
    evidence: tuple[NeutralizationEvidence, ...]
