"""Deterministic ordering for family coverage gaps."""

from .family_coverage_gap import FamilyCoverageGap


def family_coverage_gap_order_key(
    value: FamilyCoverageGap,
) -> tuple[str, str, int, int, tuple[str, ...]]:
    """Order by family, reason, source position, and sample call path."""

    return (
        value.cwe_id,
        value.reason_code,
        value.sample_span.start_byte,
        value.sample_span.end_byte,
        value.sample_target_path or (),
    )
