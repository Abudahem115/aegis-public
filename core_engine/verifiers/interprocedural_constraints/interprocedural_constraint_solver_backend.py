"""Backend contract for one immutable interprocedural candidate-path constraint."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from ..contracts import ConstraintEvaluation, SolverLimits
    from .interprocedural_candidate_path_constraint import (
        InterproceduralCandidatePathConstraint,
    )


@runtime_checkable
class InterproceduralConstraintSolverBackend(Protocol):
    """Bounded solver adapter that returns copied result values only."""

    name: str
    version: str

    def solve(
        self,
        constraint: InterproceduralCandidatePathConstraint,
        limits: SolverLimits,
    ) -> ConstraintEvaluation:
        """Evaluate one constraint without exposing native solver objects."""
        ...
