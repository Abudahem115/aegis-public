"""Build Python for and for-else without re-evaluating the iterable."""

from tree_sitter import Node

from ....exceptions import CFGConstructionError
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...cfg import CFGEdgeKind, CFGNodeKind
from .append_python_cfg_edge import append_python_cfg_edge
from .append_python_cfg_node import append_python_cfg_node
from .connect_python_pending_edges import connect_python_pending_edges
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_loop_context import PythonLoopContext
from .python_pending_edge import PythonPendingEdge


def build_python_for_statement(
    state: PythonCFGBuilderState,
    node: Node,
    incoming: tuple[PythonPendingEdge, ...],
) -> tuple[PythonPendingEdge, ...]:
    """Separate iterable initialization from repeated next-item requests."""

    from .build_python_block import build_python_block
    from .build_python_loop_else import build_python_loop_else
    from .record_python_unsupported_statement import record_python_unsupported_statement

    if any(child.type == "async" for child in node.children):
        return record_python_unsupported_statement(
            state,
            node,
            "async_for_statement",
            incoming,
        )
    target = node.child_by_field_name("left")
    iterable = node.child_by_field_name("right")
    body = node.child_by_field_name("body")
    if target is None or iterable is None or body is None:
        raise CFGConstructionError(
            "Pinned Python grammar omitted required for-statement fields.",
            f"Byte: {node.start_byte}.",
        )
    init_id = append_python_cfg_node(
        state,
        CFGNodeKind.ITERATOR_INIT,
        source_span_from_node(iterable),
    )
    connect_python_pending_edges(state, incoming, init_id)
    next_id = append_python_cfg_node(
        state,
        CFGNodeKind.ITERATOR_NEXT,
        source_span_from_node(target),
    )
    append_python_cfg_edge(state, init_id, next_id, CFGEdgeKind.NORMAL)
    context = PythonLoopContext(next_id)
    state.loop_stack.append(context)
    body_exits = build_python_block(
        state,
        body,
        (PythonPendingEdge(next_id, CFGEdgeKind.ITERATE),),
    )
    state.loop_stack.pop()
    connect_python_pending_edges(state, body_exits, next_id)
    normal_exits = build_python_loop_else(
        state,
        node,
        (PythonPendingEdge(next_id, CFGEdgeKind.EXHAUSTED),),
    )
    return normal_exits + tuple(context.break_exits)
