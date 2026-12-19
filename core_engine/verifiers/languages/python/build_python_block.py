"""Build an explicitly ordered Python statement block."""

from tree_sitter import Node

from .python_cfg_builder_state import PythonCFGBuilderState
from .python_pending_edge import PythonPendingEdge


def build_python_block(
    state: PythonCFGBuilderState,
    block: Node,
    incoming: tuple[PythonPendingEdge, ...],
) -> tuple[PythonPendingEdge, ...]:
    """Build named statements in source order inside the owning Tree session."""

    from .build_python_statement import build_python_statement

    current = incoming
    for statement in block.named_children:
        current = build_python_statement(state, statement, current)
    return current
