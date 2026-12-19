"""Immutable deterministic control-flow graph for one function."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .cfg_completeness import CFGCompleteness
from .cfg_edge import CFGEdge
from .cfg_node import CFGNode
from .unsupported_control_flow import UnsupportedControlFlow


@dataclass(frozen=True, slots=True)
class FunctionCFG:
    """Bound one function CFG to parser identity and immutable source bytes."""

    module_id: str
    definition_id: str
    source_sha256: str
    span: SourceSpan
    entry_node_id: str
    exit_node_id: str
    completeness: CFGCompleteness
    nodes: tuple[CFGNode, ...]
    edges: tuple[CFGEdge, ...]
    unsupported: tuple[UnsupportedControlFlow, ...]
