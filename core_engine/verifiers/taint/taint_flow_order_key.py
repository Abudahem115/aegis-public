"""Deterministic total ordering for taint flows."""

from .taint_flow import TaintFlow


def taint_flow_order_key(
    value: TaintFlow,
) -> tuple[int, int, int, int, tuple[str, ...], tuple[str, ...], str]:
    """Order flows by source and sink coordinates, then stable identity."""

    return (
        value.source_span.start_byte,
        value.source_span.end_byte,
        value.sink_span.start_byte,
        value.sink_argument_index,
        value.source_target_path,
        value.sink_target_path,
        value.flow_id,
    )
