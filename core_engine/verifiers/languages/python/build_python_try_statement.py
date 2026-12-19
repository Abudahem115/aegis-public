"""Build the Python try/except CFG shape with explicit exception transfers.

The model over-approximates deliberately. Every node built inside the `try`
body gets an EXCEPT transfer to every handler, because any statement may raise
and this analysis does not decide which ones can. Extra edges mean extra paths,
extra reaching definitions and extra taint -- the direction a fail-closed
verifier must err in. Under-approximating here would let a flow that exists at
runtime disappear from the graph, which is how a clear gets issued for code
that is not safe.

An exception no handler matches leaves the function through one RAISE node, so
the uncaught path stays visible instead of being dropped.
"""

from tree_sitter import Node

from ....exceptions import CFGConstructionError
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...cfg import CFGEdgeKind, CFGNodeKind
from .append_python_cfg_edge import append_python_cfg_edge
from .append_python_cfg_node import append_python_cfg_node
from .connect_python_pending_edges import connect_python_pending_edges
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_pending_edge import PythonPendingEdge


def build_python_try_statement(
    state: PythonCFGBuilderState,
    node: Node,
    incoming: tuple[PythonPendingEdge, ...],
) -> tuple[PythonPendingEdge, ...]:
    """Build a try with one or more plain except clauses."""

    from .build_python_block import build_python_block
    from .build_python_finally_clause import build_python_finally_clause
    from .python_try_statement_unsupported_kind import (
        python_try_statement_unsupported_kind,
    )
    from .record_python_unsupported_statement import (
        record_python_unsupported_statement,
    )

    unsupported_kind = python_try_statement_unsupported_kind(node)
    if unsupported_kind is not None:
        return record_python_unsupported_statement(
            state,
            node,
            unsupported_kind,
            incoming,
        )
    body = node.child_by_field_name("body")
    if body is None:
        raise CFGConstructionError(
            "Pinned Python grammar omitted a required try-statement body.",
            f"Byte: {node.start_byte}.",
        )
    first_body_node = len(state.nodes)
    exits = list(build_python_block(state, body, incoming))
    guarded_node_ids = tuple(
        value.node_id for value in state.nodes[first_body_node:]
    )
    unmatched: tuple[PythonPendingEdge, ...] = ()
    for handler in node.children:
        if handler.type != "except_clause":
            continue
        clause_children = list(handler.children)
        blocks = [child for child in clause_children if child.type == "block"]
        if not clause_children or len(blocks) != 1:
            raise CFGConstructionError(
                "Pinned Python grammar returned a malformed except clause.",
                f"Byte: {handler.start_byte}.",
            )
        # A contained `except E as name` binds the name at the dispatch, so the
        # dispatch spans the pattern: the handled type is read there and the
        # alias is defined there, and both facts find this node by span.
        value = handler.child_by_field_name("value")
        dispatch_node_id = append_python_cfg_node(
            state,
            CFGNodeKind.EXCEPT_DISPATCH,
            source_span_from_node(
                value
                if value is not None and value.type == "as_pattern"
                else clause_children[0]
            ),
        )
        for guarded_node_id in guarded_node_ids:
            append_python_cfg_edge(
                state,
                guarded_node_id,
                dispatch_node_id,
                CFGEdgeKind.EXCEPT,
            )
        connect_python_pending_edges(state, unmatched, dispatch_node_id)
        exits.extend(
            build_python_block(
                state,
                blocks[0],
                (PythonPendingEdge(dispatch_node_id, CFGEdgeKind.TRUE),),
            )
        )
        unmatched = (PythonPendingEdge(dispatch_node_id, CFGEdgeKind.FALSE),)
    finally_clauses = [child for child in node.children if child.type == "finally_clause"]
    if finally_clauses:
        return build_python_finally_clause(
            state,
            node,
            finally_clauses[0],
            first_body_node,
            tuple(exits),
            unmatched,
        )
    propagate_node_id = append_python_cfg_node(
        state,
        CFGNodeKind.RAISE,
        source_span_from_node(node),
    )
    connect_python_pending_edges(state, unmatched, propagate_node_id)
    append_python_cfg_edge(
        state,
        propagate_node_id,
        state.exit_node_id,
        CFGEdgeKind.RAISE,
    )
    return tuple(exits)
