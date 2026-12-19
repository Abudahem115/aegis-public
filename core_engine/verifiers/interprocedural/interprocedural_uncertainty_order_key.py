"""Canonical call-scoped uncertainty ordering."""

from .interprocedural_uncertainty import InterproceduralUncertainty


def interprocedural_uncertainty_order_key(
    value: InterproceduralUncertainty,
) -> tuple[str, int, int, str, str]:
    """Order uncertainty without relying on container insertion order."""

    return (
        value.caller_module_id,
        value.call_span.start_byte,
        value.call_span.end_byte,
        value.call_edge_id,
        value.reason,
    )
