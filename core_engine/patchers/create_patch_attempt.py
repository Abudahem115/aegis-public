"""Create one self-validating reverify-after-apply patch attempt."""

from ..exceptions import PatcherContractError
from ..validation import FileSnapshot
from ..verifiers.project_verification import ProjectVerificationResult
from .contracts import (
    PatchAttempt,
    PatchProposal,
    patch_attempt_contract_error,
    patch_attempt_id,
    patch_attempt_outcome_for_reverification,
)
from .contracts.patch_constants import PATCH_ATTEMPT_SCHEMA_VERSION


def create_patch_attempt(
    proposal: PatchProposal,
    patched_snapshot: FileSnapshot,
    attempt_number: int,
    reverification_result: ProjectVerificationResult,
) -> PatchAttempt:
    """Derive, identify, and validate one attempt from full project evidence."""

    outcome = patch_attempt_outcome_for_reverification(
        reverification_result, proposal.baseline_result, proposal.finding_id
    )
    attempt_id = patch_attempt_id(
        PATCH_ATTEMPT_SCHEMA_VERSION,
        proposal.proposal_id,
        patched_snapshot.sha256,
        attempt_number,
        outcome.value,
        reverification_result.result_id,
    )
    attempt = PatchAttempt(
        attempt_schema_version=PATCH_ATTEMPT_SCHEMA_VERSION,
        attempt_id=attempt_id,
        proposal=proposal,
        patched_snapshot=patched_snapshot,
        attempt_number=attempt_number,
        outcome=outcome,
        reverification_result=reverification_result,
    )
    contract_error = patch_attempt_contract_error(attempt)
    if contract_error is not None:
        raise PatcherContractError(
            "Reverification did not produce a valid patch attempt.",
            contract_error,
        )
    return attempt
