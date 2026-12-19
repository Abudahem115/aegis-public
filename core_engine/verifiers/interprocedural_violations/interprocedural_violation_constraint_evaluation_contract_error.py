"""Cross-contract validation for one interprocedural candidate-violation evaluation."""

import re

from ..contracts import ConstraintEvaluation, SolverLimits, SolverResult
from .interprocedural_candidate_violation_constraint import (
    InterproceduralCandidateViolationConstraint,
)
from .interprocedural_candidate_violation_constraint_formula_sha256 import (
    interprocedural_candidate_violation_constraint_formula_sha256,
)


def interprocedural_violation_constraint_evaluation_contract_error(
    evaluation: object,
    constraint: object,
    limits: object,
    solver_name: object,
    solver_version: object,
) -> str | None:
    """Return the first evaluation, formula, or solver provenance violation."""

    if not isinstance(evaluation, ConstraintEvaluation):
        return f"Expected ConstraintEvaluation, got {type(evaluation).__name__}."
    if not isinstance(constraint, InterproceduralCandidateViolationConstraint):
        return (
            f"Expected InterproceduralCandidateViolationConstraint, "
            f"got {type(constraint).__name__}."
        )
    if not isinstance(limits, SolverLimits):
        return f"Expected SolverLimits, got {type(limits).__name__}."
    if (
        not isinstance(solver_name, str)
        or not solver_name
        or "\x00" in solver_name
        or not isinstance(solver_version, str)
        or not solver_version
        or "\x00" in solver_version
    ):
        return "Solver backend identity is malformed."
    if (
        evaluation.constraint_id != constraint.constraint_id
        or evaluation.constraint_kind is not constraint.constraint_kind
        or evaluation.encoding_profile != constraint.encoding_profile
        or evaluation.solver_name != solver_name
        or evaluation.solver_version != solver_version
        or evaluation.solver_timeout_ms != limits.timeout_ms
        or evaluation.solver_resource_limit != limits.resource_limit
        or not isinstance(evaluation.solver_result, SolverResult)
        or not isinstance(evaluation.formula_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", evaluation.formula_sha256) is None
        or evaluation.formula_sha256
        != interprocedural_candidate_violation_constraint_formula_sha256(constraint)
    ):
        return "Violation evaluation identity, formula, or provenance differs."
    if evaluation.solver_result is SolverResult.UNKNOWN:
        if (
            not isinstance(evaluation.reason, str)
            or not evaluation.reason
            or "\x00" in evaluation.reason
        ):
            return "UNKNOWN requires one safe explicit reason."
    elif evaluation.reason is not None:
        return "SAT and UNSAT evaluations must not carry an UNKNOWN reason."
    if (
        constraint.unsupported_reasons
        and evaluation.solver_result is not SolverResult.UNKNOWN
    ):
        return "An unencoded violation constraint can only produce UNKNOWN."
    return None
