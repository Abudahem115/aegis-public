"""Append one bounded copied node to Python CFG state."""

from ....exceptions import VerifierResourceLimitError
from ....parsers import SourceSpan
from ...cfg import CFGNode, CFGNodeKind
from ...cfg.limits import MAX_CFG_NODES_PER_FUNCTION
from .make_python_cfg_node_id import make_python_cfg_node_id
from .python_cfg_builder_state import PythonCFGBuilderState


def append_python_cfg_node(
    state: PythonCFGBuilderState,
    kind: CFGNodeKind,
    span: SourceSpan,
) -> str:
    """Copy one syntax location into bounded language-neutral CFG state."""

    if len(state.nodes) >= MAX_CFG_NODES_PER_FUNCTION:
        raise VerifierResourceLimitError(
            "Python CFG node budget exceeded.",
            f"Limit: {MAX_CFG_NODES_PER_FUNCTION}; definition: {state.definition_id}.",
        )
    node_id = make_python_cfg_node_id(state, kind, span)
    state.nodes.append(
        CFGNode(
            node_id=node_id,
            kind=kind,
            module_id=state.module_id,
            definition_id=state.definition_id,
            source_sha256=state.source_sha256,
            span=span,
        )
    )
    return node_id
