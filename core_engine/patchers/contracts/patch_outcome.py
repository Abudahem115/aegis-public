"""Immutable end-to-end remediation journey for one witnessed finding."""

from dataclasses import dataclass

from .patch_attempt import PatchAttempt
from .patch_outcome_state import PatchOutcomeState
from .patch_proposal import PatchProposal


@dataclass(frozen=True, slots=True)
class PatchOutcome:
    """Bind one proposal to its bounded ordered reverification attempts."""

    outcome_schema_version: str
    outcome_id: str
    finding_id: str
    proposal: PatchProposal
    attempts: tuple[PatchAttempt, ...]
    state: PatchOutcomeState
