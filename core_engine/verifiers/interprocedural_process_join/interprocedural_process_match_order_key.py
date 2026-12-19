"""Deterministic sort key for InterproceduralProcessMatch."""

from .interprocedural_process_match import InterproceduralProcessMatch


def interprocedural_process_match_order_key(
    match: InterproceduralProcessMatch,
) -> tuple[str, int, int, int, str, str]:
    """Sort by callee module, sink span, argument index, invocation ID, flow ID."""

    return (
        match.callee_module_id,
        match.sink_span.start_byte,
        match.sink_span.end_byte,
        match.sink_argument_index,
        match.process_invocation_evaluation_id,
        match.interprocedural_flow_id,
    )
