"""Canonical uncertainty propagation for one rule evaluation."""

from .rule_evaluation import RuleEvaluation
from .solver_result import SolverResult


def rule_evaluation_uncertainty_reasons(
    value: RuleEvaluation,
) -> tuple[str, ...]:
    """Add every local UNKNOWN reason without changing execution status."""

    reasons = set(value.uncertainty_reasons)
    reasons.update(
        f"constraint:{evaluation.constraint_id}:unknown:{evaluation.reason}"
        for evaluation in value.constraint_evaluations
        if evaluation.solver_result is SolverResult.UNKNOWN
    )
    return tuple(sorted(reasons))
