"""Terminal disposition of one finding's remediation journey."""

from enum import StrEnum


class PatchOutcomeState(StrEnum):
    """Whether a finding's patch journey reached approval-readiness or exhausted retries.

    Two states may enter functional tests and human approval.
    `VERIFIED_PENDING_APPROVAL` is a full-project re-scan that is complete and
    free of findings. `COVERAGE_PARTIAL_PENDING_APPROVAL` is a re-scan free of
    findings whose only incompleteness is family-coverage accounting; it keeps
    that label through approval, where it needs its own phrase, and through the
    final re-scan after the write.
    """

    VERIFIED_PENDING_APPROVAL = "verified_pending_approval"
    ESCALATED_MANUAL = "escalated_manual"
    COVERAGE_PARTIAL_PENDING_APPROVAL = "coverage_partial_pending_approval"


PENDING_APPROVAL_STATES = frozenset(
    {
        PatchOutcomeState.VERIFIED_PENDING_APPROVAL,
        PatchOutcomeState.COVERAGE_PARTIAL_PENDING_APPROVAL,
    }
)
