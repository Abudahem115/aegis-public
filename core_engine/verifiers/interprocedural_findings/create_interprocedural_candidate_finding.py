"""General eligibility boundary for one interprocedural candidate-local finding."""

from ...exceptions import VerifierContractError
from ...parsers import ProjectModule
from ..cfg import ModuleCFG
from ..contracts import (
    ConstraintEvaluation,
    SolverLimits,
    SolverResult,
    solver_limits_contract_error,
)
from ..data_flow import ModuleDataFlow
from ..interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
    python_interprocedural_cwe78_shell_rule,
)
from ..interprocedural_violations import (
    InterproceduralCandidateViolationConstraint,
    interprocedural_violation_constraint_evaluation_contract_error,
    validate_interprocedural_candidate_violation_constraint,
)
from ..neutralization import CommandExecutionContext
from .constants import INTERPROCEDURAL_FINDING_SCHEMA_VERSION
from .interprocedural_candidate_finding_assessment import (
    interprocedural_candidate_finding_assessment,
)
from .interprocedural_candidate_finding_evidence import (
    interprocedural_candidate_finding_evidence,
)
from .interprocedural_candidate_finding_id import interprocedural_candidate_finding_id
from .interprocedural_candidate_finding_message import (
    interprocedural_candidate_finding_message,
)
from .interprocedural_candidate_finding_scope import (
    interprocedural_candidate_finding_scope,
)
from .interprocedural_candidate_violation_witness import (
    InterproceduralCandidateViolationWitness,
)
from .interprocedural_finding import InterproceduralFinding
from .validate_interprocedural_candidate_finding import (
    validate_interprocedural_candidate_finding,
)


def create_interprocedural_candidate_finding(
    constraint: InterproceduralCandidateViolationConstraint,
    evaluation: ConstraintEvaluation,
    witness: InterproceduralCandidateViolationWitness | None,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    result: InterproceduralRuleResult,
    candidate: InterproceduralRuleCandidate,
    context: CommandExecutionContext,
) -> InterproceduralFinding | None:
    """Create only an eligible witnessed SAT finding; retain others as evaluations."""

    validate_interprocedural_candidate_violation_constraint(
        constraint,
        module,
        graph,
        data_flow,
        result,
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
    evaluation_error = interprocedural_violation_constraint_evaluation_contract_error(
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
    if not isinstance(witness, InterproceduralCandidateViolationWitness):
        raise VerifierContractError("SAT finding creation requires a valid witness.")
    canonical_rule = python_interprocedural_cwe78_shell_rule()
    finding = InterproceduralFinding(
        finding_schema_version=INTERPROCEDURAL_FINDING_SCHEMA_VERSION,
        finding_id=interprocedural_candidate_finding_id(
            canonical_rule, candidate, constraint
        ),
        rule_id=canonical_rule.rule_id,
        rule_version=canonical_rule.rule_version,
        cwe_id=canonical_rule.cwe_id,
        candidate_id=candidate.candidate_id,
        message=interprocedural_candidate_finding_message(canonical_rule),
        assessment=interprocedural_candidate_finding_assessment(evaluation, witness),
        scope=interprocedural_candidate_finding_scope(
            graph,
            data_flow,
            result,
            candidate,
            constraint,
            witness,
            context,
        ),
        evidence=interprocedural_candidate_finding_evidence(
            candidate, constraint, witness
        ),
    )
    validate_interprocedural_candidate_finding(
        finding,
        constraint,
        evaluation,
        witness,
        module,
        graph,
        data_flow,
        result,
        candidate,
        context,
    )
    return finding
