"""Immutable provenance-bound CFG node."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .cfg_node_kind import CFGNodeKind


@dataclass(frozen=True, slots=True)
class CFGNode:
    """One copied AEGis value with no Tree-sitter object lifetime dependency."""

    node_id: str
    kind: CFGNodeKind
    module_id: str
    definition_id: str
    source_sha256: str
    span: SourceSpan
