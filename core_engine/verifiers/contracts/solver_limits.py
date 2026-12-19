"""Immutable per-constraint native solver budgets."""

from dataclasses import dataclass

from .solver_limits_constants import (
    DEFAULT_SOLVER_RESOURCE_LIMIT,
    DEFAULT_SOLVER_TIMEOUT_MS,
)


@dataclass(frozen=True, slots=True)
class SolverLimits:
    """Bound wall-clock-like solver time and internal solver resources."""

    timeout_ms: int = DEFAULT_SOLVER_TIMEOUT_MS
    resource_limit: int = DEFAULT_SOLVER_RESOURCE_LIMIT
