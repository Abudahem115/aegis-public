"""Validation for per-constraint solver budgets."""

from .solver_limits import SolverLimits
from .solver_limits_constants import (
    MAX_SOLVER_RESOURCE_LIMIT,
    MAX_SOLVER_TIMEOUT_MS,
    MIN_SOLVER_RESOURCE_LIMIT,
    MIN_SOLVER_TIMEOUT_MS,
)


def solver_limits_contract_error(value: object) -> str | None:
    """Return the first malformed or out-of-range solver limit."""

    if not isinstance(value, SolverLimits):
        return f"Expected SolverLimits, got {type(value).__name__}."
    if (
        not isinstance(value.timeout_ms, int)
        or isinstance(value.timeout_ms, bool)
        or not MIN_SOLVER_TIMEOUT_MS <= value.timeout_ms <= MAX_SOLVER_TIMEOUT_MS
    ):
        return "Solver timeout is not an allowed positive millisecond budget."
    if (
        not isinstance(value.resource_limit, int)
        or isinstance(value.resource_limit, bool)
        or not MIN_SOLVER_RESOURCE_LIMIT
        <= value.resource_limit
        <= MAX_SOLVER_RESOURCE_LIMIT
    ):
        return "Solver resource limit is not an allowed positive budget."
    return None
