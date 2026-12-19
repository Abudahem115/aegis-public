"""Immutable explicit HITL decision record for one patch outcome."""

from dataclasses import dataclass

from .patch_approval_state import PatchApprovalState
from .patch_outcome import PatchOutcome


@dataclass(frozen=True, slots=True)
class PatchApprovalDecision:
    """Bind one human reviewer's explicit decision to one patch outcome."""

    decision_schema_version: str
    decision_id: str
    outcome: PatchOutcome
    decision: PatchApprovalState
    reviewer_id: str
