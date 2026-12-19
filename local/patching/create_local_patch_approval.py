"""Capture one explicit terminal-bound HITL decision for a verified patch."""

from collections.abc import Callable

from core_engine.exceptions import PatchApplicationDeniedError
from core_engine.patchers.contracts import (
    PatchApprovalDecision,
    PatchApprovalState,
    PatchOutcome,
    PatchOutcomeState,
    patch_approval_decision_contract_error,
    patch_approval_decision_id,
)
from core_engine.patchers.contracts.patch_constants import (
    PATCH_APPROVAL_DECISION_SCHEMA_VERSION,
)
from core_engine.patchers.contracts.patch_outcome_state import PENDING_APPROVAL_STATES

from .local_reviewer_identity import local_reviewer_identity
from .patch_qualification import PatchQualification
from .patch_qualification_contract_error import patch_qualification_contract_error
from .patch_qualification_state import PatchQualificationState


def create_local_patch_approval(
    qualification: PatchQualification,
    prompt: Callable[[str], str] = input,
) -> PatchApprovalDecision:
    """Require functional qualification before a proposal-bound confirmation."""

    qualification_error = patch_qualification_contract_error(qualification)
    outcome: PatchOutcome = qualification.outcome
    if outcome.state not in PENDING_APPROVAL_STATES:
        raise PatchApplicationDeniedError(
            "Only a pending-approval patch outcome can enter local approval.",
            outcome.outcome_id,
        )
    if (
        qualification_error is not None
        or qualification.state is not PatchQualificationState.QUALIFIED
    ):
        raise PatchApplicationDeniedError(
            "Patch approval requires passing baseline and patched functional tests.",
            qualification_error or qualification.state.value,
        )
    if outcome.state is PatchOutcomeState.COVERAGE_PARTIAL_PENDING_APPROVAL:
        # A different phrase on purpose: the person accepts a repair whose
        # re-scan found nothing but could not account for every surface, and
        # the words they type say so, so it cannot be approved by habit.
        confirmation = f"APPLY WITH PARTIAL COVERAGE {outcome.proposal.proposal_id}"
        header = (
            "The re-scan no longer found this finding, but family coverage stayed partial, "
            "so the repair is not proven complete.\n"
            "Type the exact phrase to accept that and modify the project file:\n"
        )
    else:
        confirmation = f"APPLY {outcome.proposal.proposal_id}"
        header = "Type the exact approval phrase to modify the project file:\n"
    response = prompt(f"{header}{confirmation}\n> ")
    decision = (
        PatchApprovalState.APPROVED
        if response == confirmation
        else PatchApprovalState.REJECTED
    )
    reviewer_id = local_reviewer_identity()
    decision_id = patch_approval_decision_id(
        PATCH_APPROVAL_DECISION_SCHEMA_VERSION,
        outcome.outcome_id,
        decision.value,
        reviewer_id,
    )
    approval = PatchApprovalDecision(
        decision_schema_version=PATCH_APPROVAL_DECISION_SCHEMA_VERSION,
        decision_id=decision_id,
        outcome=outcome,
        decision=decision,
        reviewer_id=reviewer_id,
    )
    contract_error = patch_approval_decision_contract_error(approval)
    if contract_error is not None:
        raise PatchApplicationDeniedError(
            "Local patch approval failed its contract.",
            contract_error,
        )
    return approval
