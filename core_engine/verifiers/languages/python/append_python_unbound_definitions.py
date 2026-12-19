"""Seed explicit entry-unbound state for Python local names."""

from ....exceptions import VerifierResourceLimitError
from ....parsers import SourceSpan
from ...data_flow import DefinitionKind, VariableDefinition
from ...data_flow.limits import MAX_DEFINITIONS_PER_FUNCTION
from .make_python_variable_definition_id import make_python_variable_definition_id
from .python_data_flow_builder_state import PythonDataFlowBuilderState


def append_python_unbound_definitions(
    state: PythonDataFlowBuilderState,
    parameter_names: frozenset[str],
    entry_span: SourceSpan,
) -> None:
    """Represent paths where a local is read before a runtime definition."""

    for name in sorted(state.local_names - parameter_names):
        if len(state.definitions) >= MAX_DEFINITIONS_PER_FUNCTION:
            raise VerifierResourceLimitError(
                "Python data-flow definition budget exceeded.",
                (
                    f"Limit: {MAX_DEFINITIONS_PER_FUNCTION}; "
                    f"definition: {state.function_definition_id}."
                ),
            )
        definition_id = make_python_variable_definition_id(
            state,
            name,
            DefinitionKind.UNBOUND,
            entry_span,
        )
        state.definitions.append(
            VariableDefinition(
                definition_id=definition_id,
                name=name,
                kind=DefinitionKind.UNBOUND,
                cfg_node_id=state.entry_node_id,
                span=entry_span,
            )
        )
