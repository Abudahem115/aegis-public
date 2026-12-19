"""General fail-closed composition of one candidate violation constraint."""

from dataclasses import replace

from ..exceptions import VerifierContractError
from ..parsers import ProjectModule
from .cfg import ModuleCFG
from .constraints import (
    CandidatePathConstraint,
    path_constraint_evaluation_contract_error,
    validate_candidate_path_constraint,
)
from .contracts import (
    ConstraintEvaluation,
    ConstraintKind,
    SolverLimits,
    SolverResult,
    solver_limits_contract_error,
)
from .data_flow import ModuleDataFlow
from .neutralization import (
    CandidateAnalysisContext,
    NeutralizationEvaluation,
    NeutralizationOutcome,
    validate_neutralization_evaluation,
)
from .rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from .taint import ModuleTaint
from .violations import (
    CandidateViolationConstraint,
    validate_candidate_violation_constraint,
)
from .violations.candidate_violation_constraint_id import (
    candidate_violation_constraint_id,
)
from .violations.constants import (
    CANDIDATE_VIOLATION_CONSTRAINT_SCHEMA_VERSION,
    CANDIDATE_VIOLATION_ENCODING_PROFILE,
    CANDIDATE_VIOLATION_LIMITATIONS,
)


def build_candidate_violation_constraint(
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: CandidateAnalysisContext,
    path_constraint: CandidatePathConstraint,
    path_evaluation: ConstraintEvaluation,
    neutralization_evaluation: NeutralizationEvaluation,
) -> CandidateViolationConstraint:
    """Compose decided upstream semantics and preserve every UNKNOWN."""

    if not isinstance(path_evaluation, ConstraintEvaluation):
        raise VerifierContractError("Path evaluation is not a contract value.")
    if not isinstance(path_constraint, CandidatePathConstraint):
        raise VerifierContractError("Path constraint is not a contract value.")
    if not isinstance(neutralization_evaluation, NeutralizationEvaluation):
        raise VerifierContractError(
            "Neutralization evaluation is not a contract value."
        )
    if not isinstance(candidate, RuleCandidate):
        raise VerifierContractError("Candidate is not a rule contract value.")
    validate_candidate_path_constraint(
        path_constraint,
        graph,
        data_flow,
        rule_result,
        candidate,
    )
    validate_neutralization_evaluation(
        neutralization_evaluation,
        module,
        graph,
        data_flow,
        module_taint,
        rule,
        rule_result,
        candidate,
        context,
    )
    path_limits = SolverLimits(
        timeout_ms=path_evaluation.solver_timeout_ms,
        resource_limit=path_evaluation.solver_resource_limit,
    )
    limits_error = solver_limits_contract_error(path_limits)
    if limits_error is not None:
        raise VerifierContractError(
            "Path evaluation carries invalid solver limits.",
            limits_error,
        )
    path_evaluation_error = path_constraint_evaluation_contract_error(
        path_evaluation,
        path_constraint,
        path_limits,
        path_evaluation.solver_name,
        path_evaluation.solver_version,
    )
    if path_evaluation_error is not None:
        raise VerifierContractError(
            "Path evaluation is not valid for the supplied constraint.",
            path_evaluation_error,
        )
    unsupported: list[str] = []
    if path_evaluation.solver_result is SolverResult.UNKNOWN:
        unsupported.append("path_feasibility_unknown")
    if neutralization_evaluation.outcome is NeutralizationOutcome.UNKNOWN:
        unsupported.append("neutralization_unknown")
    unsupported_reasons = tuple(sorted(unsupported))
    violation_predicate_value = (
        None
        if unsupported_reasons
        else neutralization_evaluation.outcome
        is not NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT
    )
    provisional = CandidateViolationConstraint(
        constraint_schema_version=CANDIDATE_VIOLATION_CONSTRAINT_SCHEMA_VERSION,
        constraint_id="",
        constraint_kind=ConstraintKind.CANDIDATE_RULE_VIOLATION,
        encoding_profile=CANDIDATE_VIOLATION_ENCODING_PROFILE,
        rule_id=candidate.rule_id,
        rule_version=candidate.rule_version,
        candidate_id=candidate.candidate_id,
        module_id=candidate.module_id,
        function_definition_id=candidate.function_definition_id,
        source_sha256=path_constraint.source_sha256,
        path_constraint=path_constraint,
        path_evaluation=path_evaluation,
        neutralization_evaluation=neutralization_evaluation,
        violation_predicate_value=violation_predicate_value,
        unsupported_reasons=unsupported_reasons,
        limitations=CANDIDATE_VIOLATION_LIMITATIONS,
    )
    constraint = replace(
        provisional,
        constraint_id=candidate_violation_constraint_id(provisional),
    )
    validate_candidate_violation_constraint(
        constraint,
        module,
        graph,
        data_flow,
        module_taint,
        rule,
        rule_result,
        candidate,
        context,
    )
    return constraint
