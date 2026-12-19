"""Explicit deterministic ordering for verification findings."""

from .finding import Finding


def finding_order_key(value: Finding) -> tuple[int, int, str]:
    """Order findings by location and stable identity."""

    return (
        value.evidence.sink_span.start_byte,
        value.evidence.sink_span.end_byte,
        value.finding_id,
    )
