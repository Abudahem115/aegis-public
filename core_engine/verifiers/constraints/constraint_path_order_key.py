"""Deterministic ordering for candidate CFG paths."""

from .constraint_path import ConstraintPath


def constraint_path_order_key(value: ConstraintPath) -> str:
    """Order paths by their content-derived stable identity."""

    return value.path_id
