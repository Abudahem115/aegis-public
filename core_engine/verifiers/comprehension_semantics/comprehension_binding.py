"""Local variable binding inside a comprehension iteration scope."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class ComprehensionBinding:
    """Explicit loop target variable bound within the comprehension scope."""

    target_name: str
    target_span: SourceSpan
