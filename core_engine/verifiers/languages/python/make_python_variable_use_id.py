"""Create a stable Python local-use identity."""

from ....parsers import SourceSpan
from .python_data_flow_builder_state import PythonDataFlowBuilderState


def make_python_variable_use_id(
    state: PythonDataFlowBuilderState,
    name: str,
    span: SourceSpan,
) -> str:
    """Use deterministic ordinal and source identity, never process hash."""

    ordinal = state.next_use_ordinal
    state.next_use_ordinal += 1
    return (
        f"{state.function_definition_id}:data:use:{ordinal}:"
        f"{span.start_byte}:{span.end_byte}:{name}"
    )
