"""Fail-closed validation for deterministic interprocedural violation witnesses."""

from ...parsers import ProjectModule
from ..cfg import CFGEdgeKind, ModuleCFG
from ..constraints import PathLiteral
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
    interprocedural_candidate_violation_constraint_contract_error,
    interprocedural_candidate_violation_constraint_formula_sha256,
    interprocedural_violation_constraint_evaluation_contract_error,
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


def interprocedural_candidate_violation_witness_contract_error(
    witness: object,
    constraint: object,
    evaluation: object,
    module: object,
    graph: object,
    data_flow: object,
    result: object,
    candidate: object,
    context: object,
) -> str | None:
    """Return the first witness, formula, or upstream provenance violation."""

    if not isinstance(witness, InterproceduralCandidateViolationWitness):
        return (
            f"Expected InterproceduralCandidateViolationWitness, "
            f"got {type(witness).__name__}."
        )
    if not isinstance(constraint, InterproceduralCandidateViolationConstraint):
        return (
            "Witness constraint is not an InterproceduralCandidateViolationConstraint."
        )
    if not isinstance(evaluation, ConstraintEvaluation):
        return "Witness evaluation is not a ConstraintEvaluation."
    if not isinstance(module, ProjectModule):
        return "Witness module is not a ProjectModule."
    if not isinstance(graph, ModuleCFG):
        return "Witness CFG is not a ModuleCFG."
    if not isinstance(data_flow, ModuleDataFlow):
        return "Witness Data Flow is not a ModuleDataFlow."
    if not isinstance(result, InterproceduralRuleResult):
        return "Witness rule result is not an InterproceduralRuleResult."
    if not isinstance(candidate, InterproceduralRuleCandidate):
        return "Witness candidate is not an InterproceduralRuleCandidate."
    if not isinstance(context, CommandExecutionContext):
        return "Witness context is not a CommandExecutionContext."
    constraint_error = interprocedural_candidate_violation_constraint_contract_error(
        constraint,
        module,
        graph,
        data_flow,
        result,
        candidate,
        context,
    )
    if constraint_error is not None:
        return f"Witness constraint is invalid: {constraint_error}"
    limits = SolverLimits(
        timeout_ms=evaluation.solver_timeout_ms,
        resource_limit=evaluation.solver_resource_limit,
    )
    limits_error = solver_limits_contract_error(limits)
    if limits_error is not None:
        return f"Witness evaluation carries invalid solver limits: {limits_error}"
    evaluation_error = interprocedural_violation_constraint_evaluation_contract_error(
        evaluation,
        constraint,
        limits,
        evaluation.solver_name,
        evaluation.solver_version,
    )
    if evaluation_error is not None:
        return f"Witness evaluation is invalid: {evaluation_error}"
    if (
        evaluation.solver_result is not SolverResult.SAT
        or constraint.unsupported_reasons
        or constraint.violation_predicate_value is not True
    ):
        return "A witness requires a complete SAT violation formula."
    path = first_satisfiable_interprocedural_violation_path(
        constraint, data_flow, candidate
    )
    if path is None:
        return "SAT violation formula has no canonical satisfying path."
    if (
        witness.witness_schema_version
        != INTERPROCEDURAL_CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION
        or witness.constraint_id != constraint.constraint_id
        or witness.formula_sha256
        != interprocedural_candidate_violation_constraint_formula_sha256(constraint)
        or witness.evaluation_sha256 != constraint_evaluation_sha256(evaluation)
        or witness.candidate_id != constraint.candidate_id
        or witness.module_id != constraint.module_id
        or witness.function_definition_id != constraint.function_definition_id
        or witness.source_sha256 != constraint.source_sha256
        or witness.path_id != path.path_id
        or witness.witness_id
        != interprocedural_candidate_violation_witness_id(witness, path)
        or witness.limitations
        != INTERPROCEDURAL_CANDIDATE_VIOLATION_WITNESS_LIMITATIONS
    ):
        return "Witness identity, formula, evaluation, or provenance is malformed."
    if (
        not isinstance(witness.cfg_node_ids, tuple)
        or any(
            not isinstance(node_id, str) or not node_id or "\x00" in node_id
            for node_id in witness.cfg_node_ids
        )
        or not isinstance(witness.edge_kinds, tuple)
        or any(not isinstance(kind, CFGEdgeKind) for kind in witness.edge_kinds)
        or not isinstance(witness.literals, tuple)
        or any(not isinstance(literal, PathLiteral) for literal in witness.literals)
        or witness.cfg_node_ids != path.cfg_node_ids
        or witness.edge_kinds != path.edge_kinds
        or witness.literals != path.literals
    ):
        return "Witness path values do not exactly match the canonical path."
    return None
