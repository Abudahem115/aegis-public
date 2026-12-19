"""Build a `with` statement over builtin `open` as its header and its body.

The header is one CALL node spanning the `with` clause: every `open(...)` is
evaluated there and every `as` name is bound there, and both facts find this
node by span. The body follows on a NORMAL edge and the statement's exits are
the body's exits. Nothing else is needed because a file object's `__exit__`
never suppresses an exception (`python_with_statement_is_modeled`), so an
exception in the body leaves exactly as it would without the `with`. Any other
`with` is recorded as unsupported, unchanged from before.
"""

from tree_sitter import Node

from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...cfg import CFGEdgeKind, CFGNodeKind
from .append_python_cfg_node import append_python_cfg_node
from .connect_python_pending_edges import connect_python_pending_edges
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_pending_edge import PythonPendingEdge


def build_python_with_statement(
    state: PythonCFGBuilderState,
    node: Node,
    incoming: tuple[PythonPendingEdge, ...],
) -> tuple[PythonPendingEdge, ...]:
    """Build the header call and then the body, or record the refusal."""

    from .build_python_block import build_python_block
    from .python_with_statement_is_modeled import python_with_statement_is_modeled
    from .record_python_unsupported_statement import (
        record_python_unsupported_statement,
    )

    body = node.child_by_field_name("body")
    clauses = [child for child in node.named_children if child.type == "with_clause"]
    if not python_with_statement_is_modeled(node) or body is None or len(clauses) != 1:
        return record_python_unsupported_statement(
            state,
            node,
            "with_statement",
            incoming,
        )
    header_node_id = append_python_cfg_node(
        state,
        CFGNodeKind.CALL,
        source_span_from_node(clauses[0]),
    )
    connect_python_pending_edges(state, incoming, header_node_id)
    return build_python_block(
        state,
        body,
        (PythonPendingEdge(header_node_id, CFGEdgeKind.NORMAL),),
    )
