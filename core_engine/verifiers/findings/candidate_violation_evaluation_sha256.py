"""Backward-compatible candidate-violation evaluation digest."""

from ..contracts import ConstraintEvaluation, constraint_evaluation_sha256


def candidate_violation_evaluation_sha256(
    evaluation: ConstraintEvaluation,
) -> str:
    """Digest exact solver provenance and outcome without native values."""

    return constraint_evaluation_sha256(evaluation)
