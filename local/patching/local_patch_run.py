"""Immutable result of one complete local patch-preview run."""

from dataclasses import dataclass

from local.cli.frontend_result import FrontendResult

from .patch_evaluation import PatchEvaluation


@dataclass(frozen=True, slots=True)
class LocalPatchRun:
    """Carry baseline facts, evaluated proposals, and unsupported findings."""

    baseline: FrontendResult
    evaluations: tuple[PatchEvaluation, ...]
    unsupported_finding_ids: tuple[str, ...]
    deferred_finding_ids: tuple[str, ...]
