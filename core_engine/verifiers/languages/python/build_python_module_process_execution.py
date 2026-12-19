"""Build Python subprocess semantics from immutable snapshot bytes."""

from dataclasses import replace

from ....exceptions import VerifierContractError, VerifierResourceLimitError
from ....parsers import (
    CallExecutionKind,
    CallReference,
    LanguageId,
    ProjectModule,
    ScopeOwnershipKind,
)
from ....parsers.file_snapshot_contract_error import file_snapshot_contract_error
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...data_flow import ModuleDataFlow
from ...process_execution import (
    ModuleProcessExecution,
    ProcessExecutionCompleteness,
    ProcessExecutionContext,
    ProcessExecutionUncertainty,
    ProcessInvocationEvaluation,
    module_process_execution_id,
    process_execution_context_sha256,
    validate_module_process_execution,
    validate_process_execution_context,
)
from ...process_execution.constants import (
    PROCESS_EXECUTION_LIMITATIONS,
    PROCESS_EXECUTION_SCHEMA_VERSION,
)
from ...process_execution.limits import (
    MAX_PROCESS_EVIDENCE_PER_MODULE,
    MAX_PROCESS_INVOCATIONS_PER_MODULE,
    MAX_PROCESS_UNCERTAINTIES_PER_MODULE,
)
from ...process_execution.process_execution_uncertainty_order_key import (
    process_execution_uncertainty_order_key,
)
from ...process_execution.process_invocation_evaluation_order_key import (
    process_invocation_evaluation_order_key,
)
from ...taint import ModuleTaint, TaintPolicy, validate_module_taint
from .python_function_nodes import python_function_nodes
from .python_process_execution_analyzer import PythonProcessExecutionAnalyzer
from .python_subprocess_input_policy import python_subprocess_input_policy


def build_python_module_process_execution(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    policy: TaintPolicy,
    context: ProcessExecutionContext,
) -> ModuleProcessExecution:
    """Classify selected subprocess calls without leaking native syntax objects."""

    snapshot_error = file_snapshot_contract_error(snapshot)
    if snapshot_error is not None:
        raise VerifierContractError(
            "Python process analysis received an invalid snapshot.",
            snapshot_error,
        )
    if not isinstance(module, ProjectModule):
        raise VerifierContractError(
            "Python process analysis received an invalid module."
        )
    validate_module_taint(
        module_taint,
        module,
        graph,
        data_flow,
        policy,
    )
    validate_process_execution_context(context)
    if policy != python_subprocess_input_policy():
        raise VerifierContractError(
            "Python process analysis requires its exact reviewed taint policy."
        )
    if module_taint.language_id is not LanguageId.PYTHON:
        raise VerifierContractError(
            "Python process analysis received non-Python provenance."
        )
    language = load_python_language()
    tree = parse_valid_python_tree(snapshot.content, snapshot.path, language)
    syntax_by_span = {
        (node.start_byte, node.end_byte): node
        for node in python_function_nodes(tree.root_node)
    }
    data_flow_by_id = {value.definition_id: value for value in data_flow.functions}
    taint_by_id = {value.definition_id: value for value in module_taint.functions}
    selected_targets = frozenset(policy.sink_call_targets)
    calls_by_definition: dict[str, list[CallReference]] = {}
    for call in module.parsed_module.calls:
        if (
            call.execution_kind is CallExecutionKind.RUNTIME
            and call.scope.kind is ScopeOwnershipKind.DEFINITION
            and call.scope.definition_id is not None
            and call.target_path in selected_targets
        ):
            calls_by_definition.setdefault(call.scope.definition_id, []).append(call)
    selected_call_count = sum(len(values) for values in calls_by_definition.values())
    if selected_call_count > MAX_PROCESS_INVOCATIONS_PER_MODULE:
        raise VerifierResourceLimitError(
            "Python process invocation budget exceeded.",
            f"Limit: {MAX_PROCESS_INVOCATIONS_PER_MODULE}.",
        )
    invocations: list[ProcessInvocationEvaluation] = []
    for definition in module.parsed_module.definitions:
        definition_calls = tuple(calls_by_definition.get(definition.definition_id, ()))
        if not definition_calls:
            continue
        function_data_flow = data_flow_by_id.get(definition.definition_id)
        function_taint = taint_by_id.get(definition.definition_id)
        function_node = syntax_by_span.get(
            (definition.span.start_byte, definition.span.end_byte)
        )
        if (
            function_data_flow is None
            or function_taint is None
            or function_node is None
        ):
            raise VerifierContractError(
                "Selected subprocess call lacks matching Python function provenance.",
                f"Definition: {definition.definition_id}.",
            )
        analyzer = PythonProcessExecutionAnalyzer(
            snapshot.content,
            module,
            function_node,
            function_data_flow,
            function_taint,
            context,
        )
        for call in definition_calls:
            invocations.append(analyzer.analyze_call(call))
    ordered_invocations = tuple(
        sorted(invocations, key=process_invocation_evaluation_order_key)
    )
    evidence_count = sum(len(value.evidence) for value in ordered_invocations)
    if evidence_count > MAX_PROCESS_EVIDENCE_PER_MODULE:
        raise VerifierResourceLimitError(
            "Python process evidence budget exceeded.",
            f"Limit: {MAX_PROCESS_EVIDENCE_PER_MODULE}.",
        )
    uncertainties = tuple(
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
    if len(uncertainties) > MAX_PROCESS_UNCERTAINTIES_PER_MODULE:
        raise VerifierResourceLimitError(
            "Python process uncertainty budget exceeded.",
            f"Limit: {MAX_PROCESS_UNCERTAINTIES_PER_MODULE}.",
        )
    parsed = module.parsed_module
    result = ModuleProcessExecution(
        process_execution_schema_version=PROCESS_EXECUTION_SCHEMA_VERSION,
        result_id="",
        module_id=module.module_id,
        path=snapshot.path,
        source_sha256=snapshot.sha256,
        language_id=LanguageId.PYTHON,
        parser_name=parsed.parser_name,
        parser_version=parsed.parser_version,
        grammar_name=parsed.grammar_name,
        grammar_version=parsed.grammar_version,
        grammar_abi_version=parsed.grammar_abi_version,
        taint_schema_version=module_taint.taint_schema_version,
        policy_id=policy.policy_id,
        policy_version=policy.policy_version,
        policy_sha256=module_taint.policy_sha256,
        context_schema_version=context.context_schema_version,
        context_id=context.context_id,
        context_version=context.context_version,
        context_sha256=process_execution_context_sha256(context),
        platform_profile=context.platform_profile,
        completeness=(
            ProcessExecutionCompleteness.PARTIAL
            if uncertainties
            or any(
                value.completeness is ProcessExecutionCompleteness.PARTIAL
                for value in ordered_invocations
            )
            else ProcessExecutionCompleteness.COMPLETE
        ),
        limitations=PROCESS_EXECUTION_LIMITATIONS,
        invocations=ordered_invocations,
        uncertainties=uncertainties,
    )
    result = replace(result, result_id=module_process_execution_id(result))
    validate_module_process_execution(
        result,
        module,
        graph,
        data_flow,
        module_taint,
        policy,
        context,
    )
    return result
