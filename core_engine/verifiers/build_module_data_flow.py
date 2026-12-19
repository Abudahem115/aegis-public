"""General fail-closed data-flow orchestration without language branching."""

from ..exceptions import AEGisBaseException, VerifierContractError, VerifierError
from ..parsers import LanguageId, ProjectModule
from ..parsers.file_snapshot_contract_error import file_snapshot_contract_error
from ..parsers.parsed_module_contract_error import parsed_module_contract_error
from ..validation import FileSnapshot
from .cfg import ModuleCFG, validate_module_cfg
from .contracts import DataFlowBuilderPlugin
from .data_flow import ModuleDataFlow, validate_module_data_flow


def build_module_data_flow(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    language_id: LanguageId,
    plugin: DataFlowBuilderPlugin,
) -> ModuleDataFlow:
    """Build and validate one module's bounded data flow through a plugin."""

    snapshot_error = file_snapshot_contract_error(snapshot)
    if snapshot_error is not None:
        raise VerifierContractError(
            "Data flow received an invalid immutable source snapshot.",
            snapshot_error,
        )
    if not isinstance(module, ProjectModule):
        raise VerifierContractError("Data flow received an invalid project module.")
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
            "Data-flow input does not match parser provenance.",
            parsed_error,
        )
    validate_module_cfg(graph)
    parsed = module.parsed_module
    if (
        graph.module_id != module.module_id
        or graph.path != snapshot.path
        or graph.source_sha256 != snapshot.sha256
        or graph.language_id is not language_id
        or graph.parser_name != parsed.parser_name
        or graph.parser_version != parsed.parser_version
        or graph.grammar_name != parsed.grammar_name
        or graph.grammar_version != parsed.grammar_version
        or graph.grammar_abi_version != parsed.grammar_abi_version
    ):
        raise VerifierContractError(
            "Data-flow input CFG does not match source and parser provenance."
        )
    if not isinstance(plugin, DataFlowBuilderPlugin) and not (
        getattr(plugin, "language_id", None) is language_id
        and callable(getattr(plugin, "build_data_flow", None))
    ):
        raise VerifierContractError(
            "Data-flow builder plugin does not implement the required contract."
        )
    try:
        plugin_language_id = plugin.language_id
    except Exception as error:
        raise VerifierContractError(
            "Data-flow builder language identity could not be read.",
            f"{type(error).__name__}: {error}",
        ) from error
    if plugin_language_id is not language_id:
        raise VerifierContractError(
            "Data-flow builder language does not match the selected language."
        )
    try:
        result = plugin.build_data_flow(snapshot, module, graph)
    except AEGisBaseException:
        raise
    except Exception as error:
        raise VerifierError(
            "Language data-flow builder failed unexpectedly.",
            f"{type(error).__name__}: {error}",
        ) from error
    validate_module_data_flow(result, graph)
    return result
