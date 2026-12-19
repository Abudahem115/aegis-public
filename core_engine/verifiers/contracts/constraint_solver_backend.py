"""Backend contract for one immutable candidate-path constraint."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from ..constraints import CandidatePathConstraint
    from .constraint_evaluation import ConstraintEvaluation
    from .solver_limits import SolverLimits


@runtime_checkable
class ConstraintSolverBackend(Protocol):
    """Bounded solver adapter that returns copied result values only."""

    name: str
    version: str

    def solve(
        self,
        constraint: CandidatePathConstraint,
        limits: SolverLimits,
    ) -> ConstraintEvaluation:
        """Evaluate one constraint without exposing native solver objects."""
        ...
