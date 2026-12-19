"""Summarize a set of solver evaluations as one terminal line."""

from collections import Counter

from core_engine.verifiers.contracts import ConstraintEvaluation


def summarize_solver_results(evaluations: list[ConstraintEvaluation]) -> str:
    """Name the solver and count every answer, zeros included."""

    if not evaluations:
        return "no candidate, nothing to solve"
    counts = Counter(evaluation.solver_result.value for evaluation in evaluations)
    first = evaluations[0]
    return f"{first.solver_name} {first.solver_version}: " + ", ".join(
        f"{counts[value]} {value}" for value in ("sat", "unsat", "unknown")
    )
