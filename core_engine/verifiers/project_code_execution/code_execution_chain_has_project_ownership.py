"""Validate directed terminal chain ownership against actual resolved edges."""

from ...parsers import CallGraph, CallResolutionStatus
from ..interprocedural_multihop import MultiHopFlow
from ..interprocedural_multihop.interprocedural_direction import (
    InterproceduralDirection,
)


def code_execution_chain_has_project_ownership(
    trace: MultiHopFlow, graph: CallGraph
) -> bool:
    """Both forward and return hops must name the same real caller callsite."""

    current = (trace.source_module_id, trace.source_definition_id)
    for hop in trace.call_chain.hops:
        if current != (hop.from_module_id, hop.from_definition_id):
            return False
        if hop.direction is InterproceduralDirection.CALLER_TO_CALLEE:
            caller = (hop.from_module_id, hop.from_definition_id)
            callee = (hop.to_module_id, hop.to_definition_id)
        else:
            caller = (hop.to_module_id, hop.to_definition_id)
            callee = (hop.from_module_id, hop.from_definition_id)
        matches = tuple(
            edge
            for edge in graph.edges
            if edge.status is CallResolutionStatus.RESOLVED
            and edge.callee is not None
            and (edge.caller_module_id, edge.caller_definition_id or "<module>")
            == caller
            and (edge.callee.module_id, edge.callee.definition_id) == callee
            and edge.call.span == hop.call_site_span
        )
        if len(matches) != 1:
            return False
        current = (hop.to_module_id, hop.to_definition_id)
    return current == (trace.sink_module_id, trace.sink_definition_id)
