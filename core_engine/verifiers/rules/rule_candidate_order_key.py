"""Deterministic ordering for pre-solver rule candidates."""

from .rule_candidate import RuleCandidate


def rule_candidate_order_key(
    value: RuleCandidate,
) -> tuple[int, int, int, str]:
    """Order candidates by sink, source, and stable identity."""

    return (
        value.sink_span.start_byte,
        value.sink_span.end_byte,
        value.source_span.start_byte,
        value.candidate_id,
    )
