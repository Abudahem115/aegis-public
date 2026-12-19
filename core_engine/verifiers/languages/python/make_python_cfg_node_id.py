"""Create deterministic function-local CFG node identifiers."""

from ....parsers import SourceSpan
from ...cfg import CFGNodeKind
from .python_cfg_builder_state import PythonCFGBuilderState


def make_python_cfg_node_id(
    state: PythonCFGBuilderState,
    kind: CFGNodeKind,
    span: SourceSpan,
) -> str:
    """Return an opaque stable ID and advance the deterministic ordinal."""

    ordinal = state.next_node_ordinal
    state.next_node_ordinal += 1
    return (
        f"{state.definition_id}:cfg:{ordinal:06d}:"
        f"{kind.value}:{span.start_byte}:{span.end_byte}"
    )
