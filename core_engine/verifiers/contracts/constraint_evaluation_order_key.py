"""Explicit deterministic ordering for constraint evaluations."""

from .constraint_evaluation import ConstraintEvaluation


def constraint_evaluation_order_key(value: ConstraintEvaluation) -> tuple[str, str]:
    """Order evaluations by stable identity and formula digest."""

    return value.constraint_id, value.formula_sha256
