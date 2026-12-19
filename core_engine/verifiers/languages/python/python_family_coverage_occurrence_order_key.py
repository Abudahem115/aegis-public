"""Deterministic ordering for internal Python family gap occurrences."""

from ....parsers import SourceSpan


def python_family_coverage_occurrence_order_key(
    value: tuple[SourceSpan, tuple[str, ...] | None, str],
) -> tuple[int, int, tuple[str, ...], str]:
    """Order copied occurrence evidence without a lambda in the orchestrator."""

    return value[0].start_byte, value[0].end_byte, value[1] or (), value[2]
