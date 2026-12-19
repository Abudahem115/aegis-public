"""Canonical seeded-flow ordering."""

from .interprocedural_taint_flow import InterproceduralTaintFlow


def interprocedural_taint_flow_order_key(
    value: InterproceduralTaintFlow,
) -> tuple[str, int, int, int, str]:
    """Order by seed and callee sink source position."""

    return (
        value.seed_id,
        value.sink_span.start_byte,
        value.sink_span.end_byte,
        value.sink_argument_index,
        value.flow_id,
    )
