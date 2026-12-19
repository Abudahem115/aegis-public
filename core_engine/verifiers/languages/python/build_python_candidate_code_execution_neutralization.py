"""Build bounded Python CWE-94 eval/exec neutralization semantics."""

from ....exceptions import NeutralizationAnalysisError
from ....parsers import ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...contracts import VerificationExecutionStatus
from ...data_flow import DataFlowCompleteness, ModuleDataFlow
from ...neutralization import (
    AnalysisContextKind,
    CodeExecutionContext,
    NeutralizationEvaluation,
    NeutralizationOutcome,
    analysis_context_sha256,
)
from ...neutralization.constants import (
    NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
    PYTHON_EVAL_EXEC_NEUTRALIZATION_LIMITATIONS,
    PYTHON_EVAL_EXEC_NEUTRALIZATION_PROFILE,
    PYTHON_EVAL_EXEC_NEUTRALIZATION_PROFILE_VERSION,
)
from ...neutralization.neutralization_evaluation_id import (
    neutralization_evaluation_id,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...rules.languages.python.analysis_profile_constants import (
    PYTHON_CODE_EXECUTION_ANALYSIS_PROFILES,
)
from ...taint import (
    ModuleTaint,
    TaintCompleteness,
    TaintScopeCoverage,
    UnsupportedTaint,
)
from .python_builtin_name_is_trusted import python_builtin_name_is_trusted


def build_python_candidate_code_execution_neutralization(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: CodeExecutionContext,
) -> NeutralizationEvaluation:
    """Classify only exact input flow to built-in eval/exec argument zero."""

    reasons: set[str] = set()
    function_flows = tuple(
        value
        for value in data_flow.functions
        if value.definition_id == candidate.function_definition_id
    )
    function_taints = tuple(
        value
        for value in module_taint.functions
        if value.definition_id == candidate.function_definition_id
    )
    if len(function_flows) != 1 or len(function_taints) != 1:
        raise NeutralizationAnalysisError(
            "Candidate function is absent from code-execution inputs.",
            f"Candidate: {candidate.candidate_id}.",
        )
    scoped_dynamic_code_prefix = (
        module_taint.scope_coverage
        is TaintScopeCoverage.FUNCTION_LOCAL_DYNAMIC_CODE_SINK_PREFIX_PATHS
        and bool(function_flows[0].unsupported)
        and all(
            item.syntax_kind == "dynamic_namespace"
            for item in function_flows[0].unsupported
        )
        and function_taints[0].unsupported
        == tuple(
            UnsupportedTaint(
                syntax_kind="dynamic_code_sink_namespace_boundary",
                span=item.span,
                reason=(
                    "Dynamic code namespace effects remain outside the exact "
                    "candidate-prefix flow proof."
                ),
            )
            for item in function_flows[0].unsupported
        )
    )
    if (
        rule_result.execution_status is not VerificationExecutionStatus.COMPLETE
        and not scoped_dynamic_code_prefix
    ):
        reasons.add("upstream_rule_result_partial")
    if (
        function_flows[0].completeness is not DataFlowCompleteness.COMPLETE
        and not scoped_dynamic_code_prefix
    ):
        reasons.add("upstream_data_flow_partial")
    if (
        function_taints[0].completeness is not TaintCompleteness.COMPLETE
        and not scoped_dynamic_code_prefix
    ):
        reasons.add("upstream_taint_partial")
    if (
        (rule.analysis_profile_id, rule.analysis_profile_version)
        not in PYTHON_CODE_EXECUTION_ANALYSIS_PROFILES
        or rule.cwe_id != "CWE-94"
        or candidate.sink_target_path not in {("eval",), ("exec",)}
        or candidate.sink_argument_index != 0
    ):
        reasons.add("code_execution_profile_does_not_support_rule")
    sink_target_spans = frozenset(
        call.target_span
        for call in module.parsed_module.calls
        if call.span == candidate.sink_span
        and call.target_path == candidate.sink_target_path
    )
    if len(sink_target_spans) != 1 or not python_builtin_name_is_trusted(
        module,
        candidate.function_definition_id,
        "input",
        sink_target_spans,
    ) or not python_builtin_name_is_trusted(
        module,
        candidate.function_definition_id,
        candidate.sink_target_path[0],
        sink_target_spans,
    ):
        reasons.add("builtin_source_or_sink_identity_not_proven")
    outcome = NeutralizationOutcome.UNKNOWN
    if not reasons:
        outcome = NeutralizationOutcome.NOT_PRESENT
        reasons.add("no_recognized_code_neutralization")
    return NeutralizationEvaluation(
        neutralization_schema_version=NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
        evaluation_id=neutralization_evaluation_id(
            candidate,
            snapshot.sha256,
            context,
            PYTHON_EVAL_EXEC_NEUTRALIZATION_PROFILE,
            PYTHON_EVAL_EXEC_NEUTRALIZATION_PROFILE_VERSION,
        ),
        profile_id=PYTHON_EVAL_EXEC_NEUTRALIZATION_PROFILE,
        profile_version=PYTHON_EVAL_EXEC_NEUTRALIZATION_PROFILE_VERSION,
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        candidate_id=candidate.candidate_id,
        module_id=module.module_id,
        function_definition_id=candidate.function_definition_id,
        source_sha256=snapshot.sha256,
        context_id=context.context_id,
        context_version=context.context_version,
        context_sha256=analysis_context_sha256(context),
        context_kind=AnalysisContextKind.PYTHON_CODE_EXECUTION,
        shell_profile=None,
        sink_target_path=candidate.sink_target_path,
        sink_argument_index=candidate.sink_argument_index,
        sink_span=candidate.sink_span,
        outcome=outcome,
        evidence=(),
        reason_codes=tuple(sorted(reasons)),
        limitations=PYTHON_EVAL_EXEC_NEUTRALIZATION_LIMITATIONS,
    )
