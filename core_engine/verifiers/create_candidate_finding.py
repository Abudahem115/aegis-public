"""General eligibility boundary for one candidate-local finding."""

from ..exceptions import VerifierContractError
from ..parsers import ProjectModule
from .cfg import ModuleCFG
from .contracts import (
    ConstraintEvaluation,
    Finding,
    SolverLimits,
    SolverResult,
    solver_limits_contract_error,
)
from .data_flow import ModuleDataFlow
from .findings import (
    CandidateViolationWitness,
    candidate_finding_assessment,
    candidate_finding_evidence,
    candidate_finding_id,
    candidate_finding_message,
    candidate_finding_scope,
    validate_candidate_finding,
)
from .findings.constants import FINDING_SCHEMA_VERSION
from .neutralization import CandidateAnalysisContext
from .rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from .solver.violation_constraint_evaluation_contract_error import (
    violation_constraint_evaluation_contract_error,
)
from .taint import ModuleTaint
from .violations import (
    CandidateViolationConstraint,
    validate_candidate_violation_constraint,
)


def create_candidate_finding(
    constraint: CandidateViolationConstraint,
    evaluation: ConstraintEvaluation,
    witness: CandidateViolationWitness | None,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: CandidateAnalysisContext,
) -> Finding | None:
    """Create only an eligible witnessed SAT finding; retain others as evaluations."""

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
    if not isinstance(evaluation, ConstraintEvaluation):
        raise VerifierContractError("Finding evaluation is not a contract value.")
    limits = SolverLimits(
        timeout_ms=evaluation.solver_timeout_ms,
        resource_limit=evaluation.solver_resource_limit,
    )
    limits_error = solver_limits_contract_error(limits)
    if limits_error is not None:
        raise VerifierContractError(
            "Finding evaluation carries invalid solver limits.",
            limits_error,
        )
    evaluation_error = violation_constraint_evaluation_contract_error(
        evaluation,
        constraint,
        limits,
        evaluation.solver_name,
        evaluation.solver_version,
    )
    if evaluation_error is not None:
        raise VerifierContractError(
            "Finding evaluation is invalid for the violation constraint.",
            evaluation_error,
        )
    if evaluation.solver_result is not SolverResult.SAT:
        if witness is not None:
            raise VerifierContractError(
                "UNSAT or UNKNOWN evaluation cannot carry a finding witness."
            )
        return None
    if not isinstance(witness, CandidateViolationWitness):
        raise VerifierContractError("SAT finding creation requires a valid witness.")
    finding = Finding(
        finding_schema_version=FINDING_SCHEMA_VERSION,
        finding_id=candidate_finding_id(rule, candidate, constraint),
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        cwe_id=rule.cwe_id,
        candidate_id=candidate.candidate_id,
        message=candidate_finding_message(rule),
        assessment=candidate_finding_assessment(evaluation, witness),
        scope=candidate_finding_scope(
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
            constraint,
            witness,
            context,
        ),
        evidence=candidate_finding_evidence(candidate, constraint, witness),
    )
    validate_candidate_finding(
        finding,
        constraint,
        evaluation,
        witness,
        module,
        graph,
        data_flow,
        module_taint,
        rule,
        rule_result,
        candidate,
        context,
    )
    return finding
