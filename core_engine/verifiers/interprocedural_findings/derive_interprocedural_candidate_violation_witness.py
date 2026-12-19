"""General derivation of one canonical satisfying interprocedural violation witness."""

from dataclasses import replace

from ...exceptions import VerifierContractError
from ...parsers import ProjectModule
from ..cfg import ModuleCFG
from ..contracts import (
    ConstraintEvaluation,
    SolverLimits,
    SolverResult,
    constraint_evaluation_sha256,
    solver_limits_contract_error,
)
from ..data_flow import ModuleDataFlow
from ..interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
)
from ..interprocedural_violations import (
    InterproceduralCandidateViolationConstraint,
    interprocedural_candidate_violation_constraint_formula_sha256,
    interprocedural_violation_constraint_evaluation_contract_error,
    validate_interprocedural_candidate_violation_constraint,
)
from ..neutralization import CommandExecutionContext
from .constants import (
    INTERPROCEDURAL_CANDIDATE_VIOLATION_WITNESS_LIMITATIONS,
    INTERPROCEDURAL_CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION,
)
from .first_satisfiable_interprocedural_violation_path import (
    first_satisfiable_interprocedural_violation_path,
)
from .interprocedural_candidate_violation_witness import (
    InterproceduralCandidateViolationWitness,
)
from .interprocedural_candidate_violation_witness_id import (
    interprocedural_candidate_violation_witness_id,
)
from .validate_interprocedural_candidate_violation_witness import (
    validate_interprocedural_candidate_violation_witness,
)


def derive_interprocedural_candidate_violation_witness(
    constraint: InterproceduralCandidateViolationConstraint,
    evaluation: ConstraintEvaluation,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    result: InterproceduralRuleResult,
    candidate: InterproceduralRuleCandidate,
    context: CommandExecutionContext,
) -> InterproceduralCandidateViolationWitness:
    """Derive the first satisfying copied path for an eligible SAT result."""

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
    evaluation_error = interprocedural_violation_constraint_evaluation_contract_error(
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
    path = first_satisfiable_interprocedural_violation_path(
        constraint, data_flow, candidate
    )
    if path is None:
        raise VerifierContractError(
            "SAT violation result has no satisfying path in the copied formula."
        )
    provisional = InterproceduralCandidateViolationWitness(
        witness_schema_version=INTERPROCEDURAL_CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION,
        witness_id="",
        constraint_id=constraint.constraint_id,
        formula_sha256=interprocedural_candidate_violation_constraint_formula_sha256(
            constraint
        ),
        evaluation_sha256=constraint_evaluation_sha256(evaluation),
        candidate_id=constraint.candidate_id,
        module_id=constraint.module_id,
        function_definition_id=constraint.function_definition_id,
        source_sha256=constraint.source_sha256,
        path_id=path.path_id,
        cfg_node_ids=path.cfg_node_ids,
        edge_kinds=path.edge_kinds,
        literals=path.literals,
        limitations=INTERPROCEDURAL_CANDIDATE_VIOLATION_WITNESS_LIMITATIONS,
    )
    witness = replace(
        provisional,
        witness_id=interprocedural_candidate_violation_witness_id(provisional, path),
    )
    validate_interprocedural_candidate_violation_witness(
        witness,
        constraint,
        evaluation,
        module,
        graph,
        data_flow,
        result,
        candidate,
        context,
    )
    return witness
