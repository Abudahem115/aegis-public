"""Resolve pending Python transfers to one newly created node."""

from .append_python_cfg_edge import append_python_cfg_edge
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_pending_edge import PythonPendingEdge


def connect_python_pending_edges(
    state: PythonCFGBuilderState,
    incoming: tuple[PythonPendingEdge, ...],
    target_node_id: str,
) -> None:
    """Connect every explicitly ordered predecessor to the target."""

    for pending in incoming:
        append_python_cfg_edge(
            state,
            pending.source_node_id,
            target_node_id,
            pending.kind,
        )
