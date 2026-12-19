"""Copied neutralization evidence retained by one local finding."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class FindingNeutralizationEvidence:
    """Copy one recognized mechanism and its protected source spans."""

    mechanism: str
    target_path: tuple[str, ...]
    span: SourceSpan
    protected_source_spans: tuple[SourceSpan, ...]
