"""Immutable process-execution semantics for one module."""

from dataclasses import dataclass

from ...parsers import LanguageId
from .process_execution_completeness import ProcessExecutionCompleteness
from .process_execution_uncertainty import ProcessExecutionUncertainty
from .process_invocation_evaluation import ProcessInvocationEvaluation
from .process_platform_profile import ProcessPlatformProfile


@dataclass(frozen=True, slots=True)
class ModuleProcessExecution:
    """Preserve provenance and every bounded subprocess classification."""

    process_execution_schema_version: str
    result_id: str
    module_id: str
    path: str
    source_sha256: str
    language_id: LanguageId
    parser_name: str
    parser_version: str
    grammar_name: str
    grammar_version: str
    grammar_abi_version: int
    taint_schema_version: str
    policy_id: str
    policy_version: str
    policy_sha256: str
    context_schema_version: str
    context_id: str
    context_version: str
    context_sha256: str
    platform_profile: ProcessPlatformProfile
    completeness: ProcessExecutionCompleteness
    limitations: tuple[str, ...]
    invocations: tuple[ProcessInvocationEvaluation, ...]
    uncertainties: tuple[ProcessExecutionUncertainty, ...]
