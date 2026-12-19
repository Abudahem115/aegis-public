"""Fail-closed validation for one deterministic function CFG."""

import re

from ...parsers.source_span_is_within import source_span_is_within
from .cfg_completeness import CFGCompleteness
from .cfg_edge import CFGEdge
from .cfg_edge_kind import CFGEdgeKind
from .cfg_edge_order_key import cfg_edge_order_key
from .cfg_node import CFGNode
from .cfg_node_kind import CFGNodeKind
from .cfg_node_order_key import cfg_node_order_key
from .function_cfg import FunctionCFG
from .limits import MAX_CFG_EDGES_PER_FUNCTION, MAX_CFG_NODES_PER_FUNCTION
from .unsupported_control_flow import UnsupportedControlFlow
from .unsupported_control_flow_order_key import unsupported_control_flow_order_key


def function_cfg_contract_error(graph: object) -> str | None:
    """Return the first graph-contract violation, or None when valid."""

    if not isinstance(graph, FunctionCFG):
        return f"Expected FunctionCFG, got {type(graph).__name__}."
    if (
        not isinstance(graph.module_id, str)
        or not graph.module_id
        or "\x00" in graph.module_id
        or not isinstance(graph.definition_id, str)
        or not graph.definition_id
        or "\x00" in graph.definition_id
        or not isinstance(graph.source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", graph.source_sha256) is None
        or not source_span_is_within(graph.span, graph.span)
        or not isinstance(graph.entry_node_id, str)
        or not isinstance(graph.exit_node_id, str)
        or graph.entry_node_id == graph.exit_node_id
        or not isinstance(graph.completeness, CFGCompleteness)
    ):
        return "Function CFG identity, provenance, or root span is malformed."
    if (
        not isinstance(graph.nodes, tuple)
        or not graph.nodes
        or len(graph.nodes) > MAX_CFG_NODES_PER_FUNCTION
        or any(not isinstance(node, CFGNode) for node in graph.nodes)
    ):
        return "CFG nodes must be a non-empty bounded tuple."
    for node in graph.nodes:
        if (
            not isinstance(node.node_id, str)
            or not node.node_id
            or "\x00" in node.node_id
            or not isinstance(node.kind, CFGNodeKind)
            or node.module_id != graph.module_id
            or node.definition_id != graph.definition_id
            or node.source_sha256 != graph.source_sha256
            or not source_span_is_within(node.span, graph.span)
        ):
            return "CFG contains a malformed or provenance-inconsistent node."
    if graph.nodes != tuple(sorted(graph.nodes, key=cfg_node_order_key)):
        return "CFG nodes must be in explicit deterministic order."
    node_ids = tuple(node.node_id for node in graph.nodes)
    if len(node_ids) != len(set(node_ids)):
        return "CFG node identifiers must be unique."
    nodes_by_id = {node.node_id: node for node in graph.nodes}
    entry = nodes_by_id.get(graph.entry_node_id)
    exit_node = nodes_by_id.get(graph.exit_node_id)
    if (
        entry is None
        or entry.kind is not CFGNodeKind.ENTRY
        or exit_node is None
        or exit_node.kind is not CFGNodeKind.EXIT
    ):
        return "CFG entry and exit identifiers must reference their exact node kinds."
    if (
        not isinstance(graph.edges, tuple)
        or len(graph.edges) > MAX_CFG_EDGES_PER_FUNCTION
        or any(not isinstance(edge, CFGEdge) for edge in graph.edges)
    ):
        return "CFG edges must be a bounded tuple."
    if any(
        not isinstance(edge.source_node_id, str)
        or not isinstance(edge.target_node_id, str)
        or not isinstance(edge.kind, CFGEdgeKind)
        for edge in graph.edges
    ):
        return "CFG contains a malformed edge value."
    if graph.edges != tuple(sorted(graph.edges, key=cfg_edge_order_key)) or len(
        graph.edges
    ) != len(set(graph.edges)):
        return "CFG edges must be unique and explicitly ordered."
    for edge in graph.edges:
        source_node = nodes_by_id.get(edge.source_node_id)
        target_node = nodes_by_id.get(edge.target_node_id)
        if (
            source_node is None
            or target_node is None
            or not isinstance(edge.kind, CFGEdgeKind)
            or edge.source_node_id == graph.exit_node_id
            or edge.target_node_id == graph.entry_node_id
            or (
                edge.kind is CFGEdgeKind.RETURN
                and (
                    edge.target_node_id != graph.exit_node_id
                    or source_node.kind is not CFGNodeKind.RETURN
                )
            )
            or (
                edge.kind is CFGEdgeKind.RAISE
                and (
                    edge.target_node_id != graph.exit_node_id
                    or source_node.kind is not CFGNodeKind.RAISE
                )
            )
            or (
                edge.kind is CFGEdgeKind.EXCEPT
                and target_node.kind is not CFGNodeKind.EXCEPT_DISPATCH
            )
            or (
                edge.kind in {CFGEdgeKind.TRUE, CFGEdgeKind.FALSE}
                and source_node.kind
                not in {CFGNodeKind.CONDITION, CFGNodeKind.EXCEPT_DISPATCH}
            )
            or (
                edge.kind in {CFGEdgeKind.ITERATE, CFGEdgeKind.EXHAUSTED}
                and source_node.kind is not CFGNodeKind.ITERATOR_NEXT
            )
            or (
                edge.kind is CFGEdgeKind.BREAK
                and source_node.kind is not CFGNodeKind.BREAK
            )
            or (
                edge.kind is CFGEdgeKind.CONTINUE
                and (
                    source_node.kind is not CFGNodeKind.CONTINUE
                    or target_node.kind
                    not in {CFGNodeKind.CONDITION, CFGNodeKind.ITERATOR_NEXT}
                )
            )
        ):
            return "CFG contains a dangling or semantically invalid edge."
    for node in graph.nodes:
        # Any statement may raise, so an EXCEPT transfer to an enclosing
        # handler can leave a node of any kind. The per-kind arity rules below
        # constrain a node's *own* control transfer and are read without it.
        outgoing = tuple(
            edge
            for edge in graph.edges
            if edge.source_node_id == node.node_id
            and edge.kind is not CFGEdgeKind.EXCEPT
        )
        if node.kind is CFGNodeKind.RETURN and (
            len(outgoing) != 1 or outgoing[0].kind is not CFGEdgeKind.RETURN
        ):
            return "Every return node must transfer exactly once to function exit."
        if node.kind is CFGNodeKind.RAISE and (
            len(outgoing) != 1 or outgoing[0].kind is not CFGEdgeKind.RAISE
        ):
            return "Every raise node must transfer exactly once to function exit."
        if node.kind is CFGNodeKind.CONDITION and (
            len(outgoing) != 2
            or {edge.kind for edge in outgoing} != {CFGEdgeKind.TRUE, CFGEdgeKind.FALSE}
        ):
            return "Every condition node must expose explicit true and false transfers."
        if node.kind is CFGNodeKind.EXCEPT_DISPATCH:
            if len(outgoing) != 2 or {edge.kind for edge in outgoing} != {
                CFGEdgeKind.TRUE,
                CFGEdgeKind.FALSE,
            }:
                return (
                    "Every except-dispatch node must expose explicit matched and "
                    "unmatched transfers."
                )
            if not any(
                edge.kind is CFGEdgeKind.EXCEPT and edge.target_node_id == node.node_id
                for edge in graph.edges
            ):
                return "Every except-dispatch node must be reached by an except transfer."
        if node.kind is CFGNodeKind.ITERATOR_INIT and (
            len(outgoing) != 1
            or outgoing[0].kind is not CFGEdgeKind.NORMAL
            or nodes_by_id[outgoing[0].target_node_id].kind
            is not CFGNodeKind.ITERATOR_NEXT
        ):
            return "Iterator initialization must transfer once to iterator-next."
        if node.kind is CFGNodeKind.ITERATOR_NEXT and (
            len(outgoing) != 2
            or {edge.kind for edge in outgoing}
            != {CFGEdgeKind.ITERATE, CFGEdgeKind.EXHAUSTED}
        ):
            return "Iterator-next must expose iterate and exhausted transfers."
        if node.kind is CFGNodeKind.BREAK and (
            len(outgoing) != 1 or outgoing[0].kind is not CFGEdgeKind.BREAK
        ):
            return "Every break node must expose exactly one break transfer."
        if node.kind is CFGNodeKind.CONTINUE and (
            len(outgoing) != 1 or outgoing[0].kind is not CFGEdgeKind.CONTINUE
        ):
            return "Every continue node must expose exactly one continue transfer."
    if not isinstance(graph.unsupported, tuple) or any(
        not isinstance(value, UnsupportedControlFlow) for value in graph.unsupported
    ):
        return "Unsupported control flow must be a tuple of contract values."
    for value in graph.unsupported:
        if (
            not isinstance(value.syntax_kind, str)
            or not value.syntax_kind
            or "\x00" in value.syntax_kind
            or not source_span_is_within(value.span, graph.span)
            or not isinstance(value.reason, str)
            or not value.reason
            or "\x00" in value.reason
        ):
            return "CFG contains a malformed unsupported-control-flow record."
    if graph.unsupported != tuple(
        sorted(graph.unsupported, key=unsupported_control_flow_order_key)
    ):
        return "Unsupported control flow must be in explicit deterministic order."
    if (graph.completeness is CFGCompleteness.COMPLETE) != (not graph.unsupported):
        return "CFG completeness must agree with explicit unsupported syntax."
    unsupported_node_spans = tuple(
        sorted(
            (node.span.start_byte, node.span.end_byte)
            for node in graph.nodes
            if node.kind is CFGNodeKind.UNSUPPORTED
        )
    )
    unsupported_fact_spans = tuple(
        sorted(
            (value.span.start_byte, value.span.end_byte) for value in graph.unsupported
        )
    )
    if unsupported_node_spans != unsupported_fact_spans:
        return "Every unsupported CFG node must have one explicit uncertainty record."
    return None
