"""Build function CFGs from immutable Python snapshot bytes."""

from ....exceptions import CFGConstructionError, VerifierContractError
from ....parsers import LanguageId, ProjectModule, SymbolKind
from ....parsers.file_snapshot_contract_error import file_snapshot_contract_error
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....parsers.parsed_module_contract_error import parsed_module_contract_error
from ....validation import FileSnapshot
from ...cfg import CFGScopeCoverage, FunctionCFG, ModuleCFG, validate_module_cfg
from ...cfg.constants import CFG_SCHEMA_VERSION
from ...cfg.function_cfg_order_key import function_cfg_order_key
from .build_python_function_cfg import build_python_function_cfg
from .python_function_nodes import python_function_nodes


def build_python_module_cfg(
    snapshot: FileSnapshot,
    module: ProjectModule,
) -> ModuleCFG:
    """Reparse only snapshot bytes and let no native syntax object escape."""

    snapshot_error = file_snapshot_contract_error(snapshot)
    if snapshot_error is not None:
        raise VerifierContractError(
            "Python CFG builder received an invalid snapshot.",
            snapshot_error,
        )
    if not isinstance(module, ProjectModule):
        raise VerifierContractError(
            "Python CFG builder received an invalid project module."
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
            "Python CFG input does not match parser provenance.",
            parsed_error,
        )
    language = load_python_language()
    tree = parse_valid_python_tree(snapshot.content, snapshot.path, language)
    function_nodes = python_function_nodes(tree.root_node)
    nodes_by_span = {(node.start_byte, node.end_byte): node for node in function_nodes}
    function_definitions = tuple(
        definition
        for definition in module.parsed_module.definitions
        if definition.kind is SymbolKind.FUNCTION
    )
    functions: list[FunctionCFG] = []
    for definition in function_definitions:
        node = nodes_by_span.get((definition.span.start_byte, definition.span.end_byte))
        if node is None:
            raise CFGConstructionError(
                "Parser function definition has no matching Python syntax node.",
                f"Definition: {definition.definition_id}.",
            )
        functions.append(
            build_python_function_cfg(
                module.module_id,
                snapshot.sha256,
                definition,
                node,
            )
        )
    graph = ModuleCFG(
        cfg_schema_version=CFG_SCHEMA_VERSION,
        module_id=module.module_id,
        path=snapshot.path,
        source_sha256=snapshot.sha256,
        language_id=LanguageId.PYTHON,
        parser_name=module.parsed_module.parser_name,
        parser_version=module.parsed_module.parser_version,
        grammar_name=module.parsed_module.grammar_name,
        grammar_version=module.parsed_module.grammar_version,
        grammar_abi_version=module.parsed_module.grammar_abi_version,
        scope_coverage=CFGScopeCoverage.FUNCTIONS_ONLY,
        functions=tuple(sorted(functions, key=function_cfg_order_key)),
    )
    validate_module_cfg(graph)
    return graph
