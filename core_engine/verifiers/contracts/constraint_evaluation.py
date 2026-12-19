"""Immutable evaluation of one explicitly identified solver constraint."""

from dataclasses import dataclass

from .constraint_kind import ConstraintKind
from .solver_result import SolverResult


@dataclass(frozen=True, slots=True)
class ConstraintEvaluation:
    """Bind one formula digest to its local solver outcome."""

    constraint_id: str
    constraint_kind: ConstraintKind
    encoding_profile: str
    solver_name: str
    solver_version: str
    solver_timeout_ms: int
    solver_resource_limit: int
    solver_result: SolverResult
    formula_sha256: str
    reason: str | None
