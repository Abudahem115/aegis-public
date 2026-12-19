"""Validate inputs supplied to interprocedural process join."""

from ...exceptions import VerifierContractError, VerifierResourceLimitError
from ...parsers import CallGraph, LanguageId
from ..interprocedural_taint import ProjectInterproceduralTaint
from ..languages.python import python_subprocess_input_policy
from ..process_execution import (
    ModuleProcessExecution,
    ProcessExecutionContext,
    process_execution_context_sha256,
    validate_process_execution_context,
)
from ..taint import TaintPolicy, taint_policy_sha256, validate_taint_policy
from .limits import MAX_PROCESS_EXECUTIONS_PER_JOIN


def validate_interprocedural_process_join_inputs(
    interprocedural_taint: ProjectInterproceduralTaint,
    process_executions: tuple[ModuleProcessExecution, ...],
    graph: CallGraph,
    policy: TaintPolicy,
    context: ProcessExecutionContext,
    language_id: LanguageId,
) -> None:
    """Raise VerifierContractError on invalid join inputs."""

    if not isinstance(language_id, LanguageId):
        raise TypeError("language_id must be a LanguageId")
    if not isinstance(interprocedural_taint, ProjectInterproceduralTaint):
        raise VerifierContractError(
            "Interprocedural process join requires a ProjectInterproceduralTaint."
        )
    if interprocedural_taint.language_id is not language_id:
        raise VerifierContractError(
            "Interprocedural taint language does not match the selected language."
        )
    validate_taint_policy(policy)
    expected_policy_sha256 = taint_policy_sha256(policy)
    if interprocedural_taint.policy_sha256 != expected_policy_sha256:
        raise VerifierContractError(
            "Interprocedural taint policy digest does not match supplied policy."
        )
    if not isinstance(graph, CallGraph):
        raise VerifierContractError(
            "Interprocedural process join requires a CallGraph."
        )
    if graph.language_id is not language_id:
        raise VerifierContractError(
            "CallGraph language does not match the selected language."
        )
    validate_process_execution_context(context)
    expected_context_sha256 = process_execution_context_sha256(context)
    if not isinstance(process_executions, tuple):
        raise TypeError("process_executions must be a tuple of ModuleProcessExecution")
    if len(process_executions) > MAX_PROCESS_EXECUTIONS_PER_JOIN:
        raise VerifierResourceLimitError(
            "Process execution module count exceeded join budget.",
            f"Count: {len(process_executions)}, limit: {MAX_PROCESS_EXECUTIONS_PER_JOIN}.",
        )
    seen_modules: set[str] = set()
    subprocess_policy_sha256 = (
        taint_policy_sha256(python_subprocess_input_policy())
        if language_id is LanguageId.PYTHON
        else expected_policy_sha256
    )
    for pe in process_executions:
        if not isinstance(pe, ModuleProcessExecution):
            raise VerifierContractError(
                "Every element of process_executions must be a ModuleProcessExecution."
            )
        if pe.language_id is not language_id:
            raise VerifierContractError(
                "Process execution module language does not match selected language."
            )
        if pe.policy_sha256 not in (expected_policy_sha256, subprocess_policy_sha256):
            raise VerifierContractError(
                "Process execution module policy digest does not match supplied policy."
            )
        if pe.context_sha256 != expected_context_sha256:
            raise VerifierContractError(
                "Process execution module context digest does not match supplied context."
            )
        if pe.platform_profile is not context.platform_profile:
            raise VerifierContractError(
                "Process execution module platform profile does not match context."
            )
        if pe.module_id in seen_modules:
            raise VerifierContractError(
                f"Duplicate process execution module ID: {pe.module_id!r}."
            )
        seen_modules.add(pe.module_id)
