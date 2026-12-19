"""Explicit true and false exits from one Python condition expression."""

from dataclasses import dataclass

from .python_pending_edge import PythonPendingEdge


@dataclass(frozen=True, slots=True)
class PythonConditionExits:
    """Carry branch-specific pending transfers during one live build session."""

    entry_node_id: str
    true: tuple[PythonPendingEdge, ...]
    false: tuple[PythonPendingEdge, ...]
