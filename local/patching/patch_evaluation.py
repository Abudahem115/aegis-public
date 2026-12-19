"""Immutable result of evaluating one deterministic patch proposal."""

from dataclasses import dataclass

from core_engine.patchers.contracts import PatchOutcome


@dataclass(frozen=True, slots=True)
class PatchEvaluation:
    """Bind a terminal core outcome to its original project-relative file."""

    relative_path: str
    outcome: PatchOutcome
