"""Build one bounded Python reaching-definitions result."""

from tree_sitter import Node

from ....exceptions import (
    DataFlowConstructionError,
    VerifierResourceLimitError,
)
from ....parsers import ProjectModule, ScopeOwnershipKind, SymbolBindingKind
from ...cfg import FunctionCFG
from ...data_flow import (
    DataFlowCompleteness,
    DefinitionKind,
    FunctionDataFlow,
    UnsupportedDataFlow,
    validate_function_data_flow,
)
from ...data_flow.limits import MAX_UNSUPPORTED_DATA_FLOW_PER_FUNCTION
from ...data_flow.solve_reaching_definitions import solve_reaching_definitions
from ...data_flow.unsupported_data_flow_order_key import (
    unsupported_data_flow_order_key,
)
from ...data_flow.variable_definition_order_key import (
    variable_definition_order_key,
)
from ...data_flow.variable_use_order_key import variable_use_order_key
from .append_python_body_data_flow_facts import (
    append_python_body_data_flow_facts,
)
from .append_python_parameter_definitions import (
    append_python_parameter_definitions,
)
from .append_python_unbound_definitions import append_python_unbound_definitions
from .python_data_flow_builder_state import PythonDataFlowBuilderState
from .python_function_constant_names import python_function_constant_names
from .python_function_import_names import python_function_import_names
from .python_function_local_names import python_function_local_names
from .python_same_node_definition_uncertainties import (
    python_same_node_definition_uncertainties,
)


def build_python_function_data_flow(
    content: bytes,
    module: ProjectModule,
    function_node: Node,
    graph: FunctionCFG,
) -> FunctionDataFlow:
    """Normalize live syntax into copied local reaching-definition facts."""

    if (
        function_node.start_byte != graph.span.start_byte
        or function_node.end_byte != graph.span.end_byte
    ):
        raise DataFlowConstructionError(
            "Python function syntax does not match CFG provenance.",
            f"Definition: {graph.definition_id}.",
        )
    import_names = python_function_import_names(module, graph.definition_id)
    state = PythonDataFlowBuilderState(
        function_definition_id=graph.definition_id,
        entry_node_id=graph.entry_node_id,
        local_names=(
            python_function_local_names(module, graph.definition_id) | import_names
        ),
        constant_names=python_function_constant_names(function_node),
    )
    append_python_parameter_definitions(state, function_node, content)
    parameter_names = frozenset(
        value.name
        for value in state.definitions
        if value.kind is DefinitionKind.PARAMETER
    )
    entry_node = next(
        node for node in graph.nodes if node.node_id == graph.entry_node_id
    )
    append_python_unbound_definitions(
        state,
        parameter_names,
        entry_node.span,
    )
    body = function_node.child_by_field_name("body")
    if body is None:
        raise DataFlowConstructionError(
            "Pinned Python grammar omitted a function body.",
            f"Definition: {graph.definition_id}.",
        )
    append_python_body_data_flow_facts(
        state,
        body,
        graph,
        import_names,
        content,
    )
    state.unsupported.extend(
        UnsupportedDataFlow(
            value.syntax_kind,
            value.span,
            f"CFG is partial: {value.reason}",
        )
        for value in graph.unsupported
    )
    state.unsupported.extend(
        UnsupportedDataFlow(
            "dynamic_namespace",
            binding.span,
            "Dynamic namespace operations prevent complete local name flow.",
        )
        for binding in module.parsed_module.bindings
        if binding.kind is SymbolBindingKind.DYNAMIC_NAMESPACE
        and binding.scope.kind is ScopeOwnershipKind.DEFINITION
        and binding.scope.definition_id == graph.definition_id
    )
    definitions = tuple(sorted(state.definitions, key=variable_definition_order_key))
    state.unsupported.extend(python_same_node_definition_uncertainties(definitions))
    if len(state.unsupported) > MAX_UNSUPPORTED_DATA_FLOW_PER_FUNCTION:
        raise VerifierResourceLimitError(
            "Python data-flow uncertainty budget exceeded.",
            (
                f"Limit: {MAX_UNSUPPORTED_DATA_FLOW_PER_FUNCTION}; "
                f"definition: {graph.definition_id}."
            ),
        )
    uses = tuple(sorted(state.uses, key=variable_use_order_key))
    unsupported = tuple(
        sorted(set(state.unsupported), key=unsupported_data_flow_order_key)
    )
    result = FunctionDataFlow(
        module_id=graph.module_id,
        definition_id=graph.definition_id,
        source_sha256=graph.source_sha256,
        span=graph.span,
        completeness=(
            DataFlowCompleteness.COMPLETE
            if not unsupported
            else DataFlowCompleteness.PARTIAL
        ),
        definitions=definitions,
        uses=uses,
        reaching_definitions=solve_reaching_definitions(
            graph,
            definitions,
            uses,
        ),
        unsupported=unsupported,
    )
    validate_function_data_flow(result, graph)
    return result
