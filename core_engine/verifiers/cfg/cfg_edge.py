"""Immutable directed CFG edge."""

from dataclasses import dataclass

from .cfg_edge_kind import CFGEdgeKind


@dataclass(frozen=True, slots=True)
class CFGEdge:
    """Connect two AEGis node identities with an explicit transfer kind."""

    source_node_id: str
    target_node_id: str
    kind: CFGEdgeKind
