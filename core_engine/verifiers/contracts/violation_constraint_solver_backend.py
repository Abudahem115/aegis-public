"""Backend contract for one immutable candidate-violation constraint."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from ..violations import CandidateViolationConstraint
    from .constraint_evaluation import ConstraintEvaluation
    from .solver_limits import SolverLimits


@runtime_checkable
class ViolationConstraintSolverBackend(Protocol):
    """Bounded adapter for a composed candidate-local violation formula."""

    name: str
    version: str

    def solve(
        self,
        constraint: CandidateViolationConstraint,
        limits: SolverLimits,
    ) -> ConstraintEvaluation:
        """Evaluate one composed constraint without exposing native objects."""
        ...
