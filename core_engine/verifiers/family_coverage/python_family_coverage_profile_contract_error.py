"""Fail-closed contract checks for a Python family coverage profile."""

from .constants import (
    FAMILY_COVERAGE_SCHEMA_VERSION,
    MAX_FAMILY_COVERAGE_TEXT_LENGTH,
    PYTHON_312_FAMILY_COVERAGE_PROFILE_ID,
    PYTHON_312_FAMILY_COVERAGE_PROFILE_SEMANTIC_DIGEST,
    PYTHON_312_FAMILY_COVERAGE_PROFILE_VERSION,
)
from .family_coverage_support import FamilyCoverageSupport
from .family_coverage_surface import FamilyCoverageSurface
from .family_coverage_surface_order_key import family_coverage_surface_order_key
from .python_family_coverage_profile import PythonFamilyCoverageProfile
from .python_family_coverage_profile_semantic_digest import (
    python_family_coverage_profile_semantic_digest,
)


def python_family_coverage_profile_contract_error(value: object) -> str | None:
    """Return the first malformed profile provenance or surface field."""

    if not isinstance(value, PythonFamilyCoverageProfile):
        return f"Expected PythonFamilyCoverageProfile, got {type(value).__name__}."
    if (
        value.profile_schema_version != FAMILY_COVERAGE_SCHEMA_VERSION
        or value.profile_id != PYTHON_312_FAMILY_COVERAGE_PROFILE_ID
        or value.profile_version != PYTHON_312_FAMILY_COVERAGE_PROFILE_VERSION
        or value.python_version != "3.12"
        or value.platform_profiles != ("posix", "windows")
        or value.cwe_ids != (
            "CWE-125",
            "CWE-22",
            "CWE-259",
            "CWE-330",
            "CWE-427",
            "CWE-457",
            "CWE-772",
            "CWE-78",
            "CWE-79",
            "CWE-89",
            "CWE-94",
        )
    ):
        return "Family coverage profile provenance or declared scope is malformed."
    if (
        not isinstance(value.surfaces, tuple)
        or not value.surfaces
        or any(not isinstance(item, FamilyCoverageSurface) for item in value.surfaces)
    ):
        return "Family coverage surfaces must be a non-empty tuple of records."
    for surface in value.surfaces:
        if (
            not isinstance(surface.cwe_id, str)
            or surface.cwe_id not in value.cwe_ids
            or not isinstance(surface.target_path, tuple)
            or not surface.target_path
            or any(
                not isinstance(part, str) or not part for part in surface.target_path
            )
            or not isinstance(surface.argument_indices, tuple)
            or any(
                isinstance(index, bool) or not isinstance(index, int)
                for index in surface.argument_indices
            )
            or surface.argument_indices
            != tuple(sorted(set(surface.argument_indices)))
            or any(index < 0 for index in surface.argument_indices)
            or not isinstance(surface.support, FamilyCoverageSupport)
        ):
            return "Family coverage profile contains a malformed surface."
    if (
        value.surfaces
        != tuple(sorted(value.surfaces, key=family_coverage_surface_order_key))
        or len({(item.cwe_id, item.target_path) for item in value.surfaces})
        != len(value.surfaces)
    ):
        return "Family coverage surfaces must be unique and ordered."
    if (
        not isinstance(value.limitations, tuple)
        or not value.limitations
        or any(
            not isinstance(item, str)
            or not item
            or len(item) > MAX_FAMILY_COVERAGE_TEXT_LENGTH
            for item in value.limitations
        )
    ):
        return "Family coverage profile limitations must be bounded text."
    if (
        python_family_coverage_profile_semantic_digest(value)
        != PYTHON_312_FAMILY_COVERAGE_PROFILE_SEMANTIC_DIGEST
    ):
        return (
            "Family coverage profile semantics changed without a profile "
            "version and digest-lock revision."
        )
    return None
