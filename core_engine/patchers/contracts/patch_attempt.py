"""Immutable record of one reverify-after-apply patch attempt."""

from dataclasses import dataclass

from ...validation import FileSnapshot
from ...verifiers.project_verification import ProjectVerificationResult
from .patch_attempt_outcome import PatchAttemptOutcome
from .patch_proposal import PatchProposal


@dataclass(frozen=True, slots=True)
class PatchAttempt:
    """Bind one bounded retry to the real verifier evidence it produced."""

    attempt_schema_version: str
    attempt_id: str
    proposal: PatchProposal
    patched_snapshot: FileSnapshot
    attempt_number: int
    outcome: PatchAttemptOutcome
    reverification_result: ProjectVerificationResult
