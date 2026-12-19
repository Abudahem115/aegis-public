"""Private loop ownership context for Python break and continue transfers."""

from dataclasses import dataclass, field

from .python_pending_edge import PythonPendingEdge


@dataclass(slots=True)
class PythonLoopContext:
    """Bind control statements to the innermost active loop."""

    continue_target_node_id: str
    break_exits: list[PythonPendingEdge] = field(
        default_factory=list[PythonPendingEdge]
    )
