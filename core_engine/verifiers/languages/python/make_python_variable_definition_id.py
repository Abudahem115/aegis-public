"""Create a stable Python local-definition identity."""

from ....parsers import SourceSpan
from ...data_flow import DefinitionKind
from .python_data_flow_builder_state import PythonDataFlowBuilderState


def make_python_variable_definition_id(
    state: PythonDataFlowBuilderState,
    name: str,
    kind: DefinitionKind,
    span: SourceSpan,
) -> str:
    """Use deterministic ordinal and source identity, never process hash."""

    ordinal = state.next_definition_ordinal
    state.next_definition_ordinal += 1
    return (
        f"{state.function_definition_id}:data:def:{ordinal}:"
        f"{kind.value}:{span.start_byte}:{span.end_byte}:{name}"
    )
