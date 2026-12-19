"""General fail-closed taint orchestration without language branching."""

from ..exceptions import AEGisBaseException, VerifierContractError, VerifierError
from ..parsers import LanguageId, ProjectModule
from ..parsers.file_snapshot_contract_error import file_snapshot_contract_error
from ..parsers.parsed_module_contract_error import parsed_module_contract_error
from ..validation import FileSnapshot
from .cfg import ModuleCFG, validate_module_cfg
from .contracts import TaintAnalyzerPlugin
from .data_flow import ModuleDataFlow, validate_module_data_flow
from .taint import (
    ModuleTaint,
    TaintPolicy,
    validate_module_taint,
    validate_taint_policy,
)


def analyze_module_taint(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    language_id: LanguageId,
    policy: TaintPolicy,
    plugin: TaintAnalyzerPlugin,
) -> ModuleTaint:
    """Analyze one module through an explicit bounded language plugin."""

    snapshot_error = file_snapshot_contract_error(snapshot)
    if snapshot_error is not None:
        raise VerifierContractError(
            "Taint analysis received an invalid immutable source snapshot.",
            snapshot_error,
        )
    if not isinstance(module, ProjectModule):
        raise VerifierContractError("Taint analysis received an invalid module.")
    if not isinstance(language_id, LanguageId):
        raise TypeError("language_id must be a LanguageId")
    parsed_error = parsed_module_contract_error(
        module.parsed_module,
        language_id,
        expected_path=snapshot.path,
        expected_sha256=snapshot.sha256,
        expected_size_bytes=snapshot.size_bytes,
    )
    if parsed_error is not None:
        raise VerifierContractError(
            "Taint input does not match parser provenance.",
            parsed_error,
        )
    validate_module_cfg(graph)
    validate_module_data_flow(data_flow, graph)
    validate_taint_policy(policy)
    parsed = module.parsed_module
    if (
        graph.module_id != module.module_id
        or data_flow.module_id != module.module_id
        or graph.path != snapshot.path
        or data_flow.path != snapshot.path
        or graph.source_sha256 != snapshot.sha256
        or data_flow.source_sha256 != snapshot.sha256
        or graph.language_id is not language_id
        or data_flow.language_id is not language_id
        or graph.parser_name != parsed.parser_name
        or data_flow.parser_name != parsed.parser_name
        or graph.parser_version != parsed.parser_version
        or data_flow.parser_version != parsed.parser_version
        or graph.grammar_name != parsed.grammar_name
        or data_flow.grammar_name != parsed.grammar_name
        or graph.grammar_version != parsed.grammar_version
        or data_flow.grammar_version != parsed.grammar_version
        or graph.grammar_abi_version != parsed.grammar_abi_version
        or data_flow.grammar_abi_version != parsed.grammar_abi_version
    ):
        raise VerifierContractError(
            "Taint inputs do not share source and parser provenance."
        )
    if not isinstance(plugin, TaintAnalyzerPlugin) and not (
        getattr(plugin, "language_id", None) is language_id
        and callable(getattr(plugin, "analyze_taint", None))
    ):
        raise VerifierContractError(
            "Taint analyzer plugin does not implement the required contract."
        )
    try:
        plugin_language_id = plugin.language_id
    except Exception as error:
        raise VerifierContractError(
            "Taint analyzer language identity could not be read.",
            f"{type(error).__name__}: {error}",
        ) from error
    if plugin_language_id is not language_id:
        raise VerifierContractError(
            "Taint analyzer language does not match the selected language."
        )
    try:
        result = plugin.analyze_taint(
            snapshot,
            module,
            graph,
            data_flow,
            policy,
        )
    except AEGisBaseException:
        raise
    except Exception as error:
        raise VerifierError(
            "Language taint analyzer failed unexpectedly.",
            f"{type(error).__name__}: {error}",
        ) from error
    validate_module_taint(result, module, graph, data_flow, policy)
    return result
