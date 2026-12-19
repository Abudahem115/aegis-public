"""Build a `match` statement whose selected arm is decided statically.

The subject is evaluated once, then control transfers to the one arm
`python_match_selected_case` decided, or past the statement when no arm
matches. The other arms are still built, with no incoming transfer: their
nodes exist so every syntax fact has a containing node, and they are
unreachable, so nothing defined or called in them reaches anything. A `match`
whose arm cannot be decided is recorded as unsupported, unchanged from before.
"""

from tree_sitter import Node

from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...cfg import CFGEdgeKind, CFGNodeKind
from .append_python_cfg_node import append_python_cfg_node
from .connect_python_pending_edges import connect_python_pending_edges
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_pending_edge import PythonPendingEdge


def build_python_match_statement(
    state: PythonCFGBuilderState,
    node: Node,
    incoming: tuple[PythonPendingEdge, ...],
) -> tuple[PythonPendingEdge, ...]:
    """Build the decided arm reachable and every other arm unreachable."""

    from .build_python_block import build_python_block
    from .python_match_selected_case import python_match_selected_case
    from .record_python_unsupported_statement import (
        record_python_unsupported_statement,
    )

    decided, selected = python_match_selected_case(node)
    subject = node.child_by_field_name("subject")
    body = node.child_by_field_name("body")
    cases = [child for child in body.named_children if child.type == "case_clause"] if body is not None else []
    if (
        not decided
        or subject is None
        or body is None
        or any(case.child_by_field_name("consequence") is None for case in cases)
    ):
        return record_python_unsupported_statement(
            state,
            node,
            "match_statement",
            incoming,
        )
    subject_node_id = append_python_cfg_node(
        state,
        CFGNodeKind.STATEMENT,
        source_span_from_node(subject),
    )
    connect_python_pending_edges(state, incoming, subject_node_id)
    after_subject = (PythonPendingEdge(subject_node_id, CFGEdgeKind.NORMAL),)
    exits: tuple[PythonPendingEdge, ...] = () if selected is not None else after_subject
    for position, case in enumerate(cases):
        consequence = case.child_by_field_name("consequence")
        if consequence is None:
            continue
        arm_exits = build_python_block(
            state,
            consequence,
            after_subject if position == selected else (),
        )
        if position == selected:
            exits = arm_exits
    return exits
