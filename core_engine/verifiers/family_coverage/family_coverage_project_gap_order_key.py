"""Deterministic cross-module ordering for family coverage gaps."""

from .family_coverage_gap import FamilyCoverageGap


def family_coverage_project_gap_order_key(
    value: FamilyCoverageGap,
) -> tuple[str, int, int, tuple[str, ...]]:
    """Order a project gap sample by module and source location."""

    return (
        value.module_id,
        value.sample_span.start_byte,
        value.sample_span.end_byte,
        value.sample_target_path or (),
    )
