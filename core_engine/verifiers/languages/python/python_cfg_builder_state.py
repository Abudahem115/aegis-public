"""Private mutable state contained inside one Python CFG build session."""

from dataclasses import dataclass, field

from ...cfg import CFGEdge, CFGNode, UnsupportedControlFlow
from .python_loop_context import PythonLoopContext


@dataclass(slots=True)
class PythonCFGBuilderState:
    """Accumulate copied values; never store Tree-sitter Tree or Node objects."""

    module_id: str
    definition_id: str
    source_sha256: str
    exit_node_id: str
    nodes: list[CFGNode] = field(default_factory=list[CFGNode])
    edges: list[CFGEdge] = field(default_factory=list[CFGEdge])
    unsupported: list[UnsupportedControlFlow] = field(
        default_factory=list[UnsupportedControlFlow]
    )
    loop_stack: list[PythonLoopContext] = field(default_factory=list[PythonLoopContext])
    next_node_ordinal: int = 0
