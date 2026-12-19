"""Fail-closed validation for one immutable patch approval decision."""

import re

from .patch_approval_decision import PatchApprovalDecision
from .patch_approval_decision_id import patch_approval_decision_id
from .patch_approval_state import PatchApprovalState
from .patch_constants import (
    MAX_PATCH_TEXT_LENGTH,
    PATCH_APPROVAL_DECISION_SCHEMA_VERSION,
)
from .patch_outcome import PatchOutcome
from .patch_outcome_contract_error import patch_outcome_contract_error
from .patch_outcome_state import PENDING_APPROVAL_STATES


def patch_approval_decision_contract_error(value: object) -> str | None:
    """Return the first malformed decision or unverified outcome binding."""

    if not isinstance(value, PatchApprovalDecision):
        return f"Expected PatchApprovalDecision, got {type(value).__name__}."
    if (
        value.decision_schema_version != PATCH_APPROVAL_DECISION_SCHEMA_VERSION
        or not isinstance(value.decision_id, str)
        or re.fullmatch(r"patch-approval:[0-9a-f]{64}", value.decision_id) is None
        or not isinstance(value.decision, PatchApprovalState)
        or not isinstance(value.reviewer_id, str)
        or not value.reviewer_id
        or "\x00" in value.reviewer_id
        or len(value.reviewer_id) > MAX_PATCH_TEXT_LENGTH
    ):
        return "Patch approval decision identity, state, or reviewer is malformed."
    if not isinstance(value.outcome, PatchOutcome):
        return "Patch approval decision does not own a PatchOutcome contract."
    try:
        outcome_error = patch_outcome_contract_error(value.outcome)
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        return (
            f"Patch approval outcome validation failed safely: {type(error).__name__}."
        )
    if outcome_error is not None:
        return f"Patch approval outcome is malformed: {outcome_error}"
    if value.outcome.state not in PENDING_APPROVAL_STATES:
        return "Patch approval decisions require a pending-approval outcome."
    try:
        expected_id = patch_approval_decision_id(
            value.decision_schema_version,
            value.outcome.outcome_id,
            value.decision.value,
            value.reviewer_id,
        )
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        return f"Patch approval identity could not be derived safely: {type(error).__name__}."
    if value.decision_id != expected_id:
        return "Patch approval decision identity is inconsistent with its owned fields."
    return None
