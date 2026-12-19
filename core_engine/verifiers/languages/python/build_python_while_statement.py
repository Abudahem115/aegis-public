"""Build Python while and while-else control flow."""

from tree_sitter import Node

from ....exceptions import CFGConstructionError
from .connect_python_pending_edges import connect_python_pending_edges
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_loop_context import PythonLoopContext
from .python_pending_edge import PythonPendingEdge


def build_python_while_statement(
    state: PythonCFGBuilderState,
    node: Node,
    incoming: tuple[PythonPendingEdge, ...],
) -> tuple[PythonPendingEdge, ...]:
    """Re-evaluate the condition after normal body completion and continue."""

    from .build_python_block import build_python_block
    from .build_python_condition import build_python_condition
    from .build_python_loop_else import build_python_loop_else

    condition = node.child_by_field_name("condition")
    body = node.child_by_field_name("body")
    if condition is None or body is None:
        raise CFGConstructionError(
            "Pinned Python grammar omitted required while fields.",
            f"Byte: {node.start_byte}.",
        )
    condition_exits = build_python_condition(state, condition, incoming)
    context = PythonLoopContext(condition_exits.entry_node_id)
    state.loop_stack.append(context)
    body_exits = build_python_block(state, body, condition_exits.true)
    state.loop_stack.pop()
    connect_python_pending_edges(
        state,
        body_exits,
        condition_exits.entry_node_id,
    )
    normal_exits = build_python_loop_else(state, node, condition_exits.false)
    return normal_exits + tuple(context.break_exits)
