"""Immutable audit receipt for one approval-gated local file replacement."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AppliedPatch:
    """Record the exact write plus final security and functional evidence."""

    path: str
    before_sha256: str
    after_sha256: str
    proposal_id: str
    decision_id: str
    reviewer_id: str
    final_verification_result_id: str
    final_functional_test_status: str
    functional_test_image_id: str
    rollback_performed: bool
