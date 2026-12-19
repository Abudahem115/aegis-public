"""General derivation of one canonical satisfying violation witness."""

from dataclasses import replace

from ..exceptions import VerifierContractError
from ..parsers import ProjectModule
from .cfg import ModuleCFG
from .contracts import (
    ConstraintEvaluation,
    SolverLimits,
    SolverResult,
    solver_limits_contract_error,
)
from .data_flow import ModuleDataFlow
from .findings import (
    CandidateViolationWitness,
    candidate_violation_evaluation_sha256,
    candidate_violation_witness_id,
    first_satisfiable_violation_path,
    validate_candidate_violation_witness,
)
from .findings.constants import (
    CANDIDATE_VIOLATION_WITNESS_LIMITATIONS,
    CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION,
)
from .neutralization import CandidateAnalysisContext
from .rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from .solver.violation_constraint_evaluation_contract_error import (
    violation_constraint_evaluation_contract_error,
)
from .taint import ModuleTaint
from .violations import (
    CandidateViolationConstraint,
    candidate_violation_constraint_formula_sha256,
    validate_candidate_violation_constraint,
)


def derive_candidate_violation_witness(
    constraint: CandidateViolationConstraint,
    evaluation: ConstraintEvaluation,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: CandidateAnalysisContext,
) -> CandidateViolationWitness:
    """Derive the first satisfying copied path for an eligible SAT result."""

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
        raise VerifierContractError("Witness evaluation is not a contract value.")
    limits = SolverLimits(
        timeout_ms=evaluation.solver_timeout_ms,
        resource_limit=evaluation.solver_resource_limit,
    )
    limits_error = solver_limits_contract_error(limits)
    if limits_error is not None:
        raise VerifierContractError(
            "Witness evaluation carries invalid solver limits.",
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
            "Witness evaluation is invalid for the violation constraint.",
            evaluation_error,
        )
    if evaluation.solver_result is not SolverResult.SAT:
        raise VerifierContractError("Only SAT violation results can have a witness.")
    path = first_satisfiable_violation_path(constraint, data_flow, candidate)
    if path is None:
        raise VerifierContractError(
            "SAT violation result has no satisfying path in the copied formula."
        )
    provisional = CandidateViolationWitness(
        witness_schema_version=CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION,
        witness_id="",
        constraint_id=constraint.constraint_id,
        formula_sha256=candidate_violation_constraint_formula_sha256(constraint),
        evaluation_sha256=candidate_violation_evaluation_sha256(evaluation),
        candidate_id=constraint.candidate_id,
        module_id=constraint.module_id,
        function_definition_id=constraint.function_definition_id,
        source_sha256=constraint.source_sha256,
        path_id=path.path_id,
        cfg_node_ids=path.cfg_node_ids,
        edge_kinds=path.edge_kinds,
        literals=path.literals,
        limitations=CANDIDATE_VIOLATION_WITNESS_LIMITATIONS,
    )
    witness = replace(
        provisional,
        witness_id=candidate_violation_witness_id(provisional, path),
    )
    validate_candidate_violation_witness(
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
    return witness
