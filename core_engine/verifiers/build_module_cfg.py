"""General fail-closed CFG builder orchestration without language branching."""

from ..exceptions import AEGisBaseException, VerifierContractError, VerifierError
from ..parsers import LanguageId, ProjectModule
from ..parsers.file_snapshot_contract_error import file_snapshot_contract_error
from ..parsers.parsed_module_contract_error import parsed_module_contract_error
from ..validation import FileSnapshot
from .cfg import ModuleCFG, validate_module_cfg
from .contracts import CFGBuilderPlugin


def build_module_cfg(
    snapshot: FileSnapshot,
    module: ProjectModule,
    language_id: LanguageId,
    plugin: CFGBuilderPlugin,
) -> ModuleCFG:
    """Build and validate one module CFG through an explicit language plugin."""

    snapshot_error = file_snapshot_contract_error(snapshot)
    if snapshot_error is not None:
        raise VerifierContractError(
            "Verifier received an invalid immutable source snapshot.",
            snapshot_error,
        )
    if not isinstance(module, ProjectModule):
        raise VerifierContractError(
            "Verifier received an invalid project module.",
            f"Expected ProjectModule, got {type(module).__name__}.",
        )
    if (
        not isinstance(module.module_id, str)
        or not module.module_id
        or "\x00" in module.module_id
    ):
        raise VerifierContractError(
            "Verifier received an invalid project-module identity."
        )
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
            "Verifier input does not match parser provenance.",
            parsed_error,
        )
    if not isinstance(plugin, CFGBuilderPlugin) and not (
        getattr(plugin, "language_id", None) is language_id
        and callable(getattr(plugin, "build_cfg", None))
    ):
        raise VerifierContractError(
            "CFG builder plugin does not implement the required contract."
        )
    try:
        plugin_language_id = plugin.language_id
    except Exception as error:
        raise VerifierContractError(
            "CFG builder language identity could not be read.",
            f"{type(error).__name__}: {error}",
        ) from error
    if plugin_language_id is not language_id:
        raise VerifierContractError(
            "CFG builder language does not match the selected language."
        )
    try:
        graph = plugin.build_cfg(snapshot, module)
    except AEGisBaseException:
        raise
    except Exception as error:
        raise VerifierError(
            "Language CFG builder failed unexpectedly.",
            f"{type(error).__name__}: {error}",
        ) from error
    validate_module_cfg(graph)
    if graph.language_id is not language_id:
        raise VerifierContractError("CFG builder returned the wrong language identity.")
    parsed = module.parsed_module
    if (
        graph.module_id != module.module_id
        or graph.path != snapshot.path
        or graph.source_sha256 != snapshot.sha256
        or graph.parser_name != parsed.parser_name
        or graph.parser_version != parsed.parser_version
        or graph.grammar_name != parsed.grammar_name
        or graph.grammar_version != parsed.grammar_version
        or graph.grammar_abi_version != parsed.grammar_abi_version
    ):
        raise VerifierContractError(
            "CFG builder output does not preserve parser and snapshot provenance."
        )
    return graph
