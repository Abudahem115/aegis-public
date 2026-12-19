"""Immutable acyclic CFG path and its Boolean requirements."""

from dataclasses import dataclass

from ..cfg import CFGEdgeKind
from .path_literal import PathLiteral


@dataclass(frozen=True, slots=True)
class ConstraintPath:
    """One source-ordered entry-to-sink path in the relevant CFG slice."""

    path_id: str
    cfg_node_ids: tuple[str, ...]
    edge_kinds: tuple[CFGEdgeKind, ...]
    literals: tuple[PathLiteral, ...]
