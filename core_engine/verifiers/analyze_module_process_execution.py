"""General fail-closed process-execution analysis boundary."""

from ..exceptions import AEGisBaseException, VerifierContractError, VerifierError
from ..parsers import LanguageId, ProjectModule
from ..parsers.file_snapshot_contract_error import file_snapshot_contract_error
from ..validation import FileSnapshot
from .cfg import ModuleCFG
from .contracts import ProcessExecutionAnalyzerPlugin
from .data_flow import ModuleDataFlow
from .process_execution import (
    ModuleProcessExecution,
    ProcessExecutionContext,
    validate_module_process_execution,
    validate_process_execution_context,
)
from .taint import ModuleTaint, TaintPolicy, validate_module_taint


def analyze_module_process_execution(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    policy: TaintPolicy,
    context: ProcessExecutionContext,
    language_id: LanguageId,
    plugin: ProcessExecutionAnalyzerPlugin,
) -> ModuleProcessExecution:
    """Classify process roles through an explicit language plugin."""

    snapshot_error = file_snapshot_contract_error(snapshot)
    if snapshot_error is not None:
        raise VerifierContractError(
            "Process execution received an invalid immutable snapshot.",
            snapshot_error,
        )
    if not isinstance(module, ProjectModule):
        raise VerifierContractError("Process execution received an invalid module.")
    if not isinstance(language_id, LanguageId):
        raise TypeError("language_id must be a LanguageId")
    validate_module_taint(
        module_taint,
        module,
        graph,
        data_flow,
        policy,
    )
    validate_process_execution_context(context)
    if module_taint.language_id is not language_id:
        raise VerifierContractError(
            "Process execution language does not match upstream taint."
        )
    if not isinstance(plugin, ProcessExecutionAnalyzerPlugin) and not (
        getattr(plugin, "language_id", None) is language_id
        and callable(getattr(plugin, "analyze_process_execution", None))
    ):
        raise VerifierContractError(
            "Process execution plugin does not implement the required contract."
        )
    try:
        plugin_language_id = plugin.language_id
    except Exception as error:
        raise VerifierContractError(
            "Process execution plugin language identity could not be read.",
            f"{type(error).__name__}: {error}",
        ) from error
    if plugin_language_id is not language_id:
        raise VerifierContractError(
            "Process execution plugin language does not match the selected language."
        )
    try:
        result = plugin.analyze_process_execution(
            snapshot,
            module,
            graph,
            data_flow,
            module_taint,
            policy,
            context,
        )
    except AEGisBaseException:
        raise
    except Exception as error:
        raise VerifierError(
            "Language process-execution analysis failed unexpectedly.",
            f"{type(error).__name__}: {error}",
        ) from error
    validate_module_process_execution(
        result,
        module,
        graph,
        data_flow,
        module_taint,
        policy,
        context,
    )
    if result.language_id is not language_id:
        raise VerifierContractError(
            "Process execution plugin returned the wrong language identity."
        )
    if (
        result.path != snapshot.path
        or result.source_sha256 != snapshot.sha256
        or result.module_id != module.module_id
    ):
        raise VerifierContractError(
            "Process execution plugin did not preserve snapshot provenance."
        )
    return result
