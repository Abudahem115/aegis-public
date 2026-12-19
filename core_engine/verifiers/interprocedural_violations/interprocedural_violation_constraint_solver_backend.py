"""Backend contract for one immutable interprocedural candidate-violation constraint."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from ..contracts import ConstraintEvaluation, SolverLimits
    from .interprocedural_candidate_violation_constraint import (
        InterproceduralCandidateViolationConstraint,
    )


@runtime_checkable
class InterproceduralViolationConstraintSolverBackend(Protocol):
    """Bounded adapter for a composed interprocedural violation formula."""

    name: str
    version: str

    def solve(
        self,
        constraint: InterproceduralCandidateViolationConstraint,
        limits: SolverLimits,
    ) -> ConstraintEvaluation:
        """Evaluate one composed constraint without exposing native objects."""
        ...
