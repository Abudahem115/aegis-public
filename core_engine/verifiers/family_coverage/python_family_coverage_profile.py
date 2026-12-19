"""Immutable Python-version-specific family coverage contract."""

from dataclasses import dataclass

from .family_coverage_surface import FamilyCoverageSurface


@dataclass(frozen=True, slots=True)
class PythonFamilyCoverageProfile:
    """Declare the exact runtime, platforms, families, and reviewed call catalog."""

    profile_schema_version: str
    profile_id: str
    profile_version: str
    python_version: str
    platform_profiles: tuple[str, ...]
    cwe_ids: tuple[str, ...]
    surfaces: tuple[FamilyCoverageSurface, ...]
    limitations: tuple[str, ...]
