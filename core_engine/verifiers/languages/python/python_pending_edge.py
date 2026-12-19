"""Internal pending transfer used while constructing a Python CFG."""

from dataclasses import dataclass

from ...cfg import CFGEdgeKind


@dataclass(frozen=True, slots=True)
class PythonPendingEdge:
    """Carry an explicit transfer kind until its target node exists."""

    source_node_id: str
    kind: CFGEdgeKind
