"""Fail-closed validation for one immutable patch outcome."""

import re

from .patch_attempt import PatchAttempt
from .patch_attempt_contract_error import patch_attempt_contract_error
from .patch_attempt_outcome import PatchAttemptOutcome
from .patch_constants import MAX_PATCH_ATTEMPTS, PATCH_OUTCOME_SCHEMA_VERSION
from .patch_outcome import PatchOutcome
from .patch_outcome_id import patch_outcome_id
from .patch_outcome_state import PatchOutcomeState
from .patch_proposal import PatchProposal
from .patch_proposal_contract_error import patch_proposal_contract_error


def patch_outcome_contract_error(value: object) -> str | None:
    """Return the first malformed outcome identity, provenance, or terminal state."""

    if not isinstance(value, PatchOutcome):
        return f"Expected PatchOutcome, got {type(value).__name__}."
    if (
        value.outcome_schema_version != PATCH_OUTCOME_SCHEMA_VERSION
        or not isinstance(value.outcome_id, str)
        or re.fullmatch(r"patch-outcome:[0-9a-f]{64}", value.outcome_id) is None
        or not isinstance(value.finding_id, str)
        or re.fullmatch(r"finding:[0-9a-f]{64}", value.finding_id) is None
    ):
        return "Patch outcome identity is malformed."
    proposal = value.proposal
    if not isinstance(proposal, PatchProposal):
        return "Patch outcome proposal is not a contract value."
    try:
        proposal_error = patch_proposal_contract_error(proposal)
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        return (
            f"Patch outcome proposal validation failed safely: {type(error).__name__}."
        )
    if proposal_error is not None:
        return f"Patch outcome proposal is malformed: {proposal_error}"
    if proposal.finding_id != value.finding_id:
        return "Patch outcome finding identity does not match its owned proposal."
    attempts = value.attempts
    if (
        not isinstance(attempts, tuple)
        or not attempts
        or len(attempts) > MAX_PATCH_ATTEMPTS
        or any(not isinstance(attempt, PatchAttempt) for attempt in attempts)
    ):
        return "Patch outcome attempts must be a non-empty bounded tuple of contracts."
    for attempt in attempts:
        try:
            attempt_error = patch_attempt_contract_error(attempt)
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            return f"Patch outcome attempt validation failed safely: {type(error).__name__}."
        if attempt_error is not None:
            return f"Patch outcome contains a malformed attempt: {attempt_error}"
        if attempt.proposal != proposal:
            return "Patch outcome attempt does not own the exact proposal contract."
    if tuple(attempt.attempt_number for attempt in attempts) != tuple(
        range(1, len(attempts) + 1)
    ):
        return "Patch outcome attempts must be ordered 1..N without gaps."
    terminal = {
        PatchAttemptOutcome.VERIFIED,
        PatchAttemptOutcome.FINDING_REMOVED_COVERAGE_PARTIAL,
    }
    if any(attempt.outcome in terminal for attempt in attempts[:-1]):
        return "Patch outcome retries must stop at the first verified attempt."
    if attempts[-1].outcome is PatchAttemptOutcome.VERIFIED:
        expected_state = PatchOutcomeState.VERIFIED_PENDING_APPROVAL
    elif attempts[-1].outcome is PatchAttemptOutcome.FINDING_REMOVED_COVERAGE_PARTIAL:
        expected_state = PatchOutcomeState.COVERAGE_PARTIAL_PENDING_APPROVAL
    elif len(attempts) >= MAX_PATCH_ATTEMPTS:
        expected_state = PatchOutcomeState.ESCALATED_MANUAL
    else:
        return "Patch outcome is not terminal: retries remain before escalation."
    if (
        not isinstance(value.state, PatchOutcomeState)
        or value.state is not expected_state
    ):
        return "Patch outcome state is not derived from its own attempt evidence."
    try:
        expected_id = patch_outcome_id(
            value.outcome_schema_version,
            value.finding_id,
            proposal.proposal_id,
            tuple(attempt.attempt_id for attempt in attempts),
            value.state.value,
        )
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        return f"Patch outcome identity could not be derived safely: {type(error).__name__}."
    if value.outcome_id != expected_id:
        return "Patch outcome identity is inconsistent with its owned fields."
    return None
