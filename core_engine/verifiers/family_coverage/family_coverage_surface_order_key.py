"""Deterministic ordering for family coverage catalog surfaces."""

from .family_coverage_surface import FamilyCoverageSurface


def family_coverage_surface_order_key(
    value: FamilyCoverageSurface,
) -> tuple[str, tuple[str, ...]]:
    """Order a surface by CWE and canonical target path."""

    return value.cwe_id, value.target_path
