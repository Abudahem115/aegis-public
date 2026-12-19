"""Build bounded function-local Python data flow from immutable bytes."""

from ....exceptions import DataFlowConstructionError, VerifierContractError
from ....parsers import LanguageId, ProjectModule
from ....parsers.file_snapshot_contract_error import file_snapshot_contract_error
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....parsers.parsed_module_contract_error import parsed_module_contract_error
from ....validation import FileSnapshot
from ...cfg import ModuleCFG, validate_module_cfg
from ...data_flow import (
    DataFlowScopeCoverage,
    FunctionDataFlow,
    ModuleDataFlow,
    validate_module_data_flow,
)
from ...data_flow.constants import DATA_FLOW_SCHEMA_VERSION
from ...data_flow.function_data_flow_order_key import function_data_flow_order_key
from .build_python_function_data_flow import build_python_function_data_flow
from .python_function_nodes import python_function_nodes


def build_python_module_data_flow(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
) -> ModuleDataFlow:
    """Reparse snapshot bytes and let no native syntax object escape."""

    snapshot_error = file_snapshot_contract_error(snapshot)
    if snapshot_error is not None:
        raise VerifierContractError(
            "Python data flow received an invalid snapshot.",
            snapshot_error,
        )
    if not isinstance(module, ProjectModule):
        raise VerifierContractError(
            "Python data flow received an invalid project module."
        )
    parsed_error = parsed_module_contract_error(
        module.parsed_module,
        LanguageId.PYTHON,
        expected_path=snapshot.path,
        expected_sha256=snapshot.sha256,
        expected_size_bytes=snapshot.size_bytes,
    )
    if parsed_error is not None:
        raise VerifierContractError(
            "Python data-flow input does not match parser provenance.",
            parsed_error,
        )
    validate_module_cfg(graph)
    parsed = module.parsed_module
    if (
        graph.module_id != module.module_id
        or graph.path != snapshot.path
        or graph.source_sha256 != snapshot.sha256
        or graph.language_id is not LanguageId.PYTHON
        or graph.parser_name != parsed.parser_name
        or graph.parser_version != parsed.parser_version
        or graph.grammar_name != parsed.grammar_name
        or graph.grammar_version != parsed.grammar_version
        or graph.grammar_abi_version != parsed.grammar_abi_version
    ):
        raise VerifierContractError(
            "Python data-flow CFG does not match source provenance."
        )
    language = load_python_language()
    tree = parse_valid_python_tree(snapshot.content, snapshot.path, language)
    syntax_by_span = {
        (node.start_byte, node.end_byte): node
        for node in python_function_nodes(tree.root_node)
    }
    functions: list[FunctionDataFlow] = []
    for function_graph in graph.functions:
        function_node = syntax_by_span.get(
            (function_graph.span.start_byte, function_graph.span.end_byte)
        )
        if function_node is None:
            raise DataFlowConstructionError(
                "CFG function has no matching Python syntax node.",
                f"Definition: {function_graph.definition_id}.",
            )
        functions.append(
            build_python_function_data_flow(
                snapshot.content,
                module,
                function_node,
                function_graph,
            )
        )
    result = ModuleDataFlow(
        data_flow_schema_version=DATA_FLOW_SCHEMA_VERSION,
        cfg_schema_version=graph.cfg_schema_version,
        module_id=graph.module_id,
        path=graph.path,
        source_sha256=graph.source_sha256,
        language_id=graph.language_id,
        parser_name=graph.parser_name,
        parser_version=graph.parser_version,
        grammar_name=graph.grammar_name,
        grammar_version=graph.grammar_version,
        grammar_abi_version=graph.grammar_abi_version,
        scope_coverage=DataFlowScopeCoverage.FUNCTION_LOCALS_ONLY,
        functions=tuple(sorted(functions, key=function_data_flow_order_key)),
    )
    validate_module_data_flow(result, graph)
    return result
