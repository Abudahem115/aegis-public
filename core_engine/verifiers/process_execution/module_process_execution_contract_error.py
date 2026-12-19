"""Fail-closed validation for module process-execution results."""

import re

from ...parsers import (
    CallExecutionKind,
    LanguageId,
    ProjectModule,
    ScopeOwnershipKind,
    SourceSpan,
)
from ..cfg import ModuleCFG
from ..data_flow import ModuleDataFlow
from ..taint import ModuleTaint, TaintPolicy
from ..taint.module_taint_contract_error import module_taint_contract_error
from .constants import (
    PROCESS_EXECUTION_LIMITATIONS,
    PROCESS_EXECUTION_SCHEMA_VERSION,
)
from .limits import (
    MAX_PROCESS_EVIDENCE_PER_MODULE,
    MAX_PROCESS_INVOCATIONS_PER_MODULE,
    MAX_PROCESS_UNCERTAINTIES_PER_MODULE,
)
from .module_process_execution import ModuleProcessExecution
from .module_process_execution_id import module_process_execution_id
from .process_execution_completeness import ProcessExecutionCompleteness
from .process_execution_context import ProcessExecutionContext
from .process_execution_context_contract_error import (
    process_execution_context_contract_error,
)
from .process_execution_context_sha256 import process_execution_context_sha256
from .process_execution_uncertainty import ProcessExecutionUncertainty
from .process_execution_uncertainty_order_key import (
    process_execution_uncertainty_order_key,
)
from .process_invocation_evaluation import ProcessInvocationEvaluation
from .process_invocation_evaluation_contract_error import (
    process_invocation_evaluation_contract_error,
)
from .process_invocation_evaluation_order_key import (
    process_invocation_evaluation_order_key,
)
from .process_parser_call_key_order_key import process_parser_call_key_order_key


def module_process_execution_contract_error(
    result: object,
    module: object,
    graph: object,
    data_flow: object,
    module_taint: object,
    policy: object,
    context: object,
) -> str | None:
    """Return the first provenance, coverage, or semantic violation."""

    if not isinstance(result, ModuleProcessExecution):
        return f"Expected ModuleProcessExecution, got {type(result).__name__}."
    if not isinstance(module, ProjectModule):
        return f"Expected ProjectModule, got {type(module).__name__}."
    if not isinstance(graph, ModuleCFG):
        return f"Expected ModuleCFG, got {type(graph).__name__}."
    if not isinstance(data_flow, ModuleDataFlow):
        return f"Expected ModuleDataFlow, got {type(data_flow).__name__}."
    if not isinstance(module_taint, ModuleTaint):
        return f"Expected ModuleTaint, got {type(module_taint).__name__}."
    if not isinstance(policy, TaintPolicy):
        return f"Expected TaintPolicy, got {type(policy).__name__}."
    if not isinstance(context, ProcessExecutionContext):
        return f"Expected ProcessExecutionContext, got {type(context).__name__}."
    context_error = process_execution_context_contract_error(context)
    if context_error is not None:
        return context_error
    taint_error = module_taint_contract_error(
        module_taint,
        module,
        graph,
        data_flow,
        policy,
    )
    if taint_error is not None:
        return f"Supplied ModuleTaint is invalid: {taint_error}"
    parsed = module.parsed_module
    if (
        result.process_execution_schema_version != PROCESS_EXECUTION_SCHEMA_VERSION
        or not isinstance(result.result_id, str)
        or re.fullmatch(r"process-execution:[0-9a-f]{64}", result.result_id) is None
        or not isinstance(result.module_id, str)
        or not result.module_id
        or "\x00" in result.module_id
        or not isinstance(result.path, str)
        or not result.path
        or "\x00" in result.path
        or not isinstance(result.source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", result.source_sha256) is None
        or not isinstance(result.language_id, LanguageId)
    ):
        return "Module process-execution identity or schema is malformed."
    if (
        result.module_id != module.module_id
        or result.module_id != module_taint.module_id
        or result.path != parsed.path
        or result.path != module_taint.path
        or result.source_sha256 != parsed.source_sha256
        or result.source_sha256 != module_taint.source_sha256
        or result.language_id is not parsed.language_id
        or result.language_id is not module_taint.language_id
    ):
        return "Module process-execution source provenance is inconsistent."
    if (
        result.parser_name != parsed.parser_name
        or result.parser_name != module_taint.parser_name
        or result.parser_version != parsed.parser_version
        or result.parser_version != module_taint.parser_version
        or result.grammar_name != parsed.grammar_name
        or result.grammar_name != module_taint.grammar_name
        or result.grammar_version != parsed.grammar_version
        or result.grammar_version != module_taint.grammar_version
        or result.grammar_abi_version != parsed.grammar_abi_version
        or result.grammar_abi_version != module_taint.grammar_abi_version
    ):
        return "Module process-execution parser provenance is inconsistent."
    if (
        result.taint_schema_version != module_taint.taint_schema_version
        or result.policy_id != policy.policy_id
        or result.policy_id != module_taint.policy_id
        or result.policy_version != policy.policy_version
        or result.policy_version != module_taint.policy_version
        or result.policy_sha256 != module_taint.policy_sha256
    ):
        return "Module process-execution taint policy provenance is inconsistent."
    if result.limitations != PROCESS_EXECUTION_LIMITATIONS:
        return "Module process-execution limitations are not the canonical profile."
    if (
        result.context_schema_version != context.context_schema_version
        or result.context_id != context.context_id
        or result.context_version != context.context_version
        or result.context_sha256 != process_execution_context_sha256(context)
        or result.platform_profile is not context.platform_profile
    ):
        return "Module process-execution target context is inconsistent."
    if (
        not isinstance(result.invocations, tuple)
        or len(result.invocations) > MAX_PROCESS_INVOCATIONS_PER_MODULE
        or any(
            not isinstance(value, ProcessInvocationEvaluation)
            for value in result.invocations
        )
        or result.invocations
        != tuple(
            sorted(result.invocations, key=process_invocation_evaluation_order_key)
        )
    ):
        return "Process invocations must be a bounded explicitly ordered tuple."
    for invocation in result.invocations:
        error = process_invocation_evaluation_contract_error(invocation)
        if error is not None:
            return error
    invocation_keys = tuple(
        (value.function_definition_id, value.span, value.target_path)
        for value in result.invocations
    )
    expected_invocation_keys = tuple(
        sorted(
            [
                (
                    call.scope.definition_id,
                    call.span,
                    call.target_path,
                )
                for call in parsed.calls
                if call.execution_kind is CallExecutionKind.RUNTIME
                and call.scope.kind is ScopeOwnershipKind.DEFINITION
                and call.scope.definition_id is not None
                and call.target_path in policy.sink_call_targets
            ],
            key=process_parser_call_key_order_key,
        )
    )
    if invocation_keys != expected_invocation_keys:
        return (
            "Process result must cover every selected runtime invocation exactly once."
        )
    upstream_flows = {
        value.flow_id: value
        for function in module_taint.functions
        for value in function.flows
    }
    evidence_values = tuple(
        evidence
        for invocation in result.invocations
        for evidence in invocation.evidence
    )
    if len(evidence_values) > MAX_PROCESS_EVIDENCE_PER_MODULE:
        return "Module process evidence budget is exceeded."
    if len(evidence_values) != len(upstream_flows):
        return "Process result must preserve every upstream taint flow exactly once."
    for invocation in result.invocations:
        for evidence in invocation.evidence:
            flow = upstream_flows.get(evidence.taint_flow_id)
            if flow is None:
                return "Process evidence references an absent upstream taint flow."
            if (
                flow.source_target_path != evidence.source_target_path
                or flow.source_span != evidence.source_span
                or flow.sink_span != invocation.span
                or flow.sink_target_path != invocation.target_path
                or flow.sink_argument_index != evidence.sink_argument_index
                or flow.definition_chain != evidence.definition_chain
            ):
                return "Process evidence does not exactly copy its upstream taint flow."
    evidence_flow_ids = tuple(value.taint_flow_id for value in evidence_values)
    if set(evidence_flow_ids) != set(upstream_flows) or len(evidence_flow_ids) != len(
        set(evidence_flow_ids)
    ):
        return "Process evidence ownership is incomplete or duplicated."
    if (
        not isinstance(result.uncertainties, tuple)
        or len(result.uncertainties) > MAX_PROCESS_UNCERTAINTIES_PER_MODULE
        or any(
            not isinstance(value, ProcessExecutionUncertainty)
            for value in result.uncertainties
        )
        or result.uncertainties
        != tuple(
            sorted(result.uncertainties, key=process_execution_uncertainty_order_key)
        )
    ):
        return "Process uncertainties must be a bounded explicitly ordered tuple."
    for uncertainty in result.uncertainties:
        if (
            not uncertainty.function_definition_id
            or "\x00" in uncertainty.function_definition_id
            or not uncertainty.syntax_kind
            or "\x00" in uncertainty.syntax_kind
            or not isinstance(uncertainty.span, SourceSpan)
            or not uncertainty.reason
            or "\x00" in uncertainty.reason
        ):
            return "Process execution uncertainty is malformed."
    expected_uncertainties = tuple(
        sorted(
            (
                ProcessExecutionUncertainty(
                    function_definition_id=function.definition_id,
                    syntax_kind=unsupported.syntax_kind,
                    span=unsupported.span,
                    reason=unsupported.reason,
                )
                for function in module_taint.functions
                for unsupported in function.unsupported
            ),
            key=process_execution_uncertainty_order_key,
        )
    )
    if result.uncertainties != expected_uncertainties:
        return "Process result does not exactly preserve upstream uncertainty."
    expected_completeness = (
        ProcessExecutionCompleteness.PARTIAL
        if result.uncertainties
        or any(
            value.completeness is ProcessExecutionCompleteness.PARTIAL
            for value in result.invocations
        )
        else ProcessExecutionCompleteness.COMPLETE
    )
    if result.completeness is not expected_completeness:
        return "Module process-execution completeness is inconsistent."
    if result.result_id != module_process_execution_id(result):
        return "Module process-execution identity does not match its content."
    return None
