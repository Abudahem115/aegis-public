"""Order key for sorting InterproceduralReturnTaintFlow."""

from .interprocedural_return_taint_flow import InterproceduralReturnTaintFlow


def interprocedural_return_taint_flow_order_key(
    flow: InterproceduralReturnTaintFlow,
) -> tuple[str, str, int, int, str]:
    """Canonical sort key for return taint flows."""

    return (
        flow.caller_module_id,
        flow.caller_definition_id,
        flow.target_span.start_byte,
        flow.target_span.end_byte,
        flow.flow_id,
    )
