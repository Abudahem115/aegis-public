"""Deterministic sort key for MultiHopFlow."""

from .multi_hop_flow import MultiHopFlow


def multi_hop_flow_order_key(
    flow: MultiHopFlow,
) -> tuple[str, str, int, int, str, str, int, int, int, str]:
    """Sort key for MultiHopFlow."""

    return (
        flow.source_module_id,
        flow.source_definition_id,
        flow.source_span.start_byte,
        flow.source_span.end_byte,
        flow.sink_module_id,
        flow.sink_definition_id,
        flow.sink_span.start_byte,
        flow.sink_span.end_byte,
        flow.sink_argument_index,
        flow.call_chain.chain_id,
    )
