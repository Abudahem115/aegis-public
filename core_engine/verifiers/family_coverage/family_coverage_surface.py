"""Immutable catalog entry for one family-relevant call surface."""

from dataclasses import dataclass

from .family_coverage_support import FamilyCoverageSupport


@dataclass(frozen=True, slots=True)
class FamilyCoverageSurface:
    """Bind one canonical call path to its CWE and supported argument positions."""

    cwe_id: str
    target_path: tuple[str, ...]
    argument_indices: tuple[int, ...]
    support: FamilyCoverageSupport
