"""Create one terminal, self-validating remediation outcome."""

from ..exceptions import PatcherContractError
from .contracts import (
    PatchAttempt,
    PatchAttemptOutcome,
    PatchOutcome,
    PatchOutcomeState,
    PatchProposal,
    patch_outcome_contract_error,
    patch_outcome_id,
)
from .contracts.patch_constants import (
    MAX_PATCH_ATTEMPTS,
    PATCH_OUTCOME_SCHEMA_VERSION,
)


def create_patch_outcome(
    proposal: PatchProposal,
    attempts: tuple[PatchAttempt, ...],
) -> PatchOutcome:
    """Derive a terminal state from ordered bounded attempt evidence."""

    if attempts and attempts[-1].outcome is PatchAttemptOutcome.VERIFIED:
        state = PatchOutcomeState.VERIFIED_PENDING_APPROVAL
    elif (
        attempts
        and attempts[-1].outcome is PatchAttemptOutcome.FINDING_REMOVED_COVERAGE_PARTIAL
    ):
        state = PatchOutcomeState.COVERAGE_PARTIAL_PENDING_APPROVAL
    elif len(attempts) == MAX_PATCH_ATTEMPTS:
        state = PatchOutcomeState.ESCALATED_MANUAL
    else:
        raise PatcherContractError(
            "Patch remediation journey is not terminal.",
            "A verified attempt or the bounded retry ceiling is required.",
        )
    outcome_id = patch_outcome_id(
        PATCH_OUTCOME_SCHEMA_VERSION,
        proposal.finding_id,
        proposal.proposal_id,
        tuple(attempt.attempt_id for attempt in attempts),
        state.value,
    )
    outcome = PatchOutcome(
        outcome_schema_version=PATCH_OUTCOME_SCHEMA_VERSION,
        outcome_id=outcome_id,
        finding_id=proposal.finding_id,
        proposal=proposal,
        attempts=attempts,
        state=state,
    )
    contract_error = patch_outcome_contract_error(outcome)
    if contract_error is not None:
        raise PatcherContractError(
            "Patch outcome failed its closed contract.",
            contract_error,
        )
    return outcome
