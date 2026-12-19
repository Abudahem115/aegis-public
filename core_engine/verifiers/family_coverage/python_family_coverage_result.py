"""Immutable coverage-accounting result for one Python module."""

from dataclasses import dataclass

from .family_coverage_gap import FamilyCoverageGap


@dataclass(frozen=True, slots=True)
class PythonFamilyCoverageResult:
    """Bind all family gaps to one immutable module and profile version."""

    result_schema_version: str
    result_id: str
    profile_id: str
    profile_version: str
    module_id: str
    path: str
    source_sha256: str
    cwe_ids: tuple[str, ...]
    gaps: tuple[FamilyCoverageGap, ...]
