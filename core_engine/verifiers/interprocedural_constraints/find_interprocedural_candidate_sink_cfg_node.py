"""Locate the terminal-function CFG node that owns one candidate sink call."""

from ...exceptions import ConstraintEncodingError
from ..cfg import CFGNode, CFGNodeKind, FunctionCFG
from ..constraints.candidate_sink_cfg_node_order_key import (
    candidate_sink_cfg_node_order_key,
)
from ..interprocedural_rules import InterproceduralRuleCandidate


def find_interprocedural_candidate_sink_cfg_node(
    graph: FunctionCFG,
    candidate: InterproceduralRuleCandidate,
) -> CFGNode:
    """Select the smallest concrete CFG node containing the sink span."""

    sink_span = candidate.evidence.multi_hop_flow.sink_span
    candidates = tuple(
        node
        for node in graph.nodes
        if node.kind not in {CFGNodeKind.ENTRY, CFGNodeKind.EXIT}
        and node.span.start_byte <= sink_span.start_byte
        and sink_span.end_byte <= node.span.end_byte
    )
    if not candidates:
        raise ConstraintEncodingError(
            "Interprocedural rule candidate sink has no containing CFG node.",
            f"Candidate: {candidate.candidate_id}.",
        )
    return min(candidates, key=candidate_sink_cfg_node_order_key)
