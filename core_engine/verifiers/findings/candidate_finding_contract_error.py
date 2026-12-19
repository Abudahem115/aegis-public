"""Fail-closed cross-contract validation for one local finding."""

from ...parsers import ProjectModule
from ..cfg import CFGCompleteness, ModuleCFG
from ..contracts import (
    ConstraintEvaluation,
    Finding,
    SolverResult,
    VerificationExecutionStatus,
    finding_structure_contract_error,
)
from ..data_flow import DataFlowCompleteness, ModuleDataFlow
from ..data_flow.constants import (
    OTHER_FUNCTION_TOLERATED_UNSUPPORTED_KINDS,
    TAINT_RESTATED_UNSUPPORTED_KIND,
)
from ..neutralization import (
    CodeExecutionContext,
    CommandExecutionContext,
    CredentialMaterialContext,
    FilesystemPathContext,
    HtmlOutputContext,
    ImportSearchPathContext,
    NeutralizationOutcome,
    RandomnessQualityContext,
    ResourceLifetimeContext,
    SequenceBoundsContext,
    SqlExecutionContext,
    VariableBindingContext,
)
from ..rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ..taint import (
    ModuleTaint,
    TaintCompleteness,
    TaintScopeCoverage,
    UnsupportedTaint,
)
from ..violations import CandidateViolationConstraint
from .candidate_finding_assessment import candidate_finding_assessment
from .candidate_finding_evidence import candidate_finding_evidence
from .candidate_finding_id import candidate_finding_id
from .candidate_finding_message import candidate_finding_message
from .candidate_finding_scope import candidate_finding_scope
from .candidate_violation_witness import CandidateViolationWitness
from .candidate_violation_witness_contract_error import (
    candidate_violation_witness_contract_error,
)
from .constants import FINDING_SCHEMA_VERSION


def candidate_finding_contract_error(
    finding: object,
    constraint: object,
    evaluation: object,
    witness: object,
    module: object,
    graph: object,
    data_flow: object,
    module_taint: object,
    rule: object,
    rule_result: object,
    candidate: object,
    context: object,
) -> str | None:
    """Return the first eligibility, evidence, or finding provenance violation."""

    structure_error = finding_structure_contract_error(finding)
    if structure_error is not None:
        return structure_error
    if not isinstance(finding, Finding):
        return "Finding structure validation returned an inconsistent type."
    if not isinstance(constraint, CandidateViolationConstraint):
        return "Finding constraint is not a CandidateViolationConstraint."
    if not isinstance(evaluation, ConstraintEvaluation):
        return "Finding evaluation is not a ConstraintEvaluation."
    if not isinstance(witness, CandidateViolationWitness):
        return "Finding witness is not a CandidateViolationWitness."
    if not isinstance(module, ProjectModule):
        return "Finding module is not a ProjectModule."
    if not isinstance(graph, ModuleCFG):
        return "Finding CFG is not a ModuleCFG."
    if not isinstance(data_flow, ModuleDataFlow):
        return "Finding Data Flow is not a ModuleDataFlow."
    if not isinstance(module_taint, ModuleTaint):
        return "Finding Taint input is not a ModuleTaint."
    if not isinstance(rule, TaintRuleDefinition):
        return "Finding rule is not a TaintRuleDefinition."
    if not isinstance(rule_result, TaintRuleResult):
        return "Finding rule result is not a TaintRuleResult."
    if not isinstance(candidate, RuleCandidate):
        return "Finding candidate is not a RuleCandidate."
    if not isinstance(
        context,
        (
            CommandExecutionContext,
            CodeExecutionContext,
            SqlExecutionContext,
            FilesystemPathContext,
            RandomnessQualityContext,
            HtmlOutputContext,
            ImportSearchPathContext,
            CredentialMaterialContext,
            ResourceLifetimeContext,
            SequenceBoundsContext,
            VariableBindingContext,
        ),
    ):
        return "Finding context is not a supported analysis context."
    witness_error = candidate_violation_witness_contract_error(
        witness,
        constraint,
        evaluation,
        module,
        graph,
        data_flow,
        module_taint,
        rule,
        rule_result,
        candidate,
        context,
    )
    if witness_error is not None:
        return f"Finding witness is invalid: {witness_error}"
    function_graphs = tuple(
        item
        for item in graph.functions
        if item.definition_id == candidate.function_definition_id
    )
    function_flows = tuple(
        item
        for item in data_flow.functions
        if item.definition_id == candidate.function_definition_id
    )
    function_taints = tuple(
        item
        for item in module_taint.functions
        if item.definition_id == candidate.function_definition_id
    )
    scoped_dynamic_code_prefix = (
        isinstance(context, CodeExecutionContext)
        and module_taint.scope_coverage
        is TaintScopeCoverage.FUNCTION_LOCAL_DYNAMIC_CODE_SINK_PREFIX_PATHS
        and len(function_flows) == 1
        and len(function_taints) == 1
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
    # A candidate is refused for its own function being partial, not for a
    # different one. A route handler nested inside `def init(app):` makes
    # `init` partial for containing it, and that says nothing about the
    # handler, whose own scope is checked in full immediately below.
    scoped_nested_definitions = (
        len(function_graphs) == 1
        and len(function_flows) == 1
        and len(function_taints) == 1
        and function_graphs[0].completeness is CFGCompleteness.COMPLETE
        and function_flows[0].completeness is DataFlowCompleteness.COMPLETE
        and function_taints[0].completeness is TaintCompleteness.COMPLETE
        and all(
            item.completeness is CFGCompleteness.COMPLETE for item in graph.functions
        )
        and all(
            item.syntax_kind in OTHER_FUNCTION_TOLERATED_UNSUPPORTED_KINDS
            for flow in data_flow.functions
            if flow.definition_id != candidate.function_definition_id
            for item in flow.unsupported
        )
        and all(
            item.syntax_kind
            in (
                OTHER_FUNCTION_TOLERATED_UNSUPPORTED_KINDS
                | {TAINT_RESTATED_UNSUPPORTED_KIND}
            )
            for taint in module_taint.functions
            if taint.definition_id != candidate.function_definition_id
            for item in taint.unsupported
        )
    )
    if (
        len(function_graphs) != 1
        or len(function_flows) != 1
        or len(function_taints) != 1
        or function_graphs[0].completeness is not CFGCompleteness.COMPLETE
        or (
            function_flows[0].completeness is not DataFlowCompleteness.COMPLETE
            and not scoped_dynamic_code_prefix
        )
        or (
            function_taints[0].completeness is not TaintCompleteness.COMPLETE
            and not scoped_dynamic_code_prefix
        )
        or (
            rule_result.execution_status is not VerificationExecutionStatus.COMPLETE
            and not scoped_dynamic_code_prefix
            and not scoped_nested_definitions
        )
        or evaluation.solver_result is not SolverResult.SAT
        or constraint.path_evaluation.solver_result is not SolverResult.SAT
        or constraint.neutralization_evaluation.outcome
        not in {
            NeutralizationOutcome.NOT_PRESENT,
            NeutralizationOutcome.INEFFECTIVE_FOR_CONTEXT,
        }
    ):
        return "Finding requires complete modeled scope and an eligible SAT result."
    if (
        finding.finding_schema_version != FINDING_SCHEMA_VERSION
        or finding.finding_id != candidate_finding_id(rule, candidate, constraint)
        or finding.rule_id != rule.rule_id
        or finding.rule_version != rule.rule_version
        or finding.cwe_id != rule.cwe_id
        or finding.candidate_id != candidate.candidate_id
        or finding.message != candidate_finding_message(rule)
        or finding.assessment != candidate_finding_assessment(evaluation, witness)
        or finding.scope
        != candidate_finding_scope(
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
            constraint,
            witness,
            context,
        )
        or finding.evidence
        != candidate_finding_evidence(candidate, constraint, witness)
    ):
        return "Finding identity, assessment, scope, or evidence differs."
    return None
