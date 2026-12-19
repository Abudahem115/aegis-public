"""Immutable fail-closed gap in one CWE-family coverage profile."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class FamilyCoverageGap:
    """Aggregate equivalent unresolved occurrences with one deterministic sample."""

    gap_id: str
    cwe_id: str
    module_id: str
    reason_code: str
    sample_span: SourceSpan
    sample_target_path: tuple[str, ...] | None
    occurrence_count: int
    detail: str
