"""Deterministic ordering for project family coverage results."""

from .python_family_coverage_result import PythonFamilyCoverageResult


def python_family_coverage_result_order_key(
    value: PythonFamilyCoverageResult,
) -> tuple[str, str, str]:
    """Order module coverage by stable module identity and profile provenance."""

    return value.module_id, value.profile_id, value.profile_version
