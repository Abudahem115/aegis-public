"""Fail-closed validation for one immutable patch attempt."""

import re

from ...verifiers.project_verification import (
    ProjectVerificationResult,
    project_verification_result_contract_error,
)
from .patch_attempt import PatchAttempt
from .patch_attempt_id import patch_attempt_id
from .patch_attempt_outcome import PatchAttemptOutcome
from .patch_attempt_outcome_for_reverification import (
    patch_attempt_outcome_for_reverification,
)
from .patch_constants import MAX_PATCH_ATTEMPTS, PATCH_ATTEMPT_SCHEMA_VERSION
from .patch_proposal import PatchProposal
from .patch_proposal_contract_error import patch_proposal_contract_error
from .patch_source_snapshot_contract_error import (
    patch_source_snapshot_contract_error,
)


def patch_attempt_contract_error(value: object) -> str | None:
    """Return the first malformed attempt, application, or reverify mismatch."""

    if not isinstance(value, PatchAttempt):
        return f"Expected PatchAttempt, got {type(value).__name__}."
    if (
        value.attempt_schema_version != PATCH_ATTEMPT_SCHEMA_VERSION
        or not isinstance(value.attempt_id, str)
        or re.fullmatch(r"patch-attempt:[0-9a-f]{64}", value.attempt_id) is None
        or not isinstance(value.attempt_number, int)
        or isinstance(value.attempt_number, bool)
        or value.attempt_number < 1
        or value.attempt_number > MAX_PATCH_ATTEMPTS
        or not isinstance(value.outcome, PatchAttemptOutcome)
    ):
        return "Patch attempt identity, ordinal, or outcome kind is malformed."
    if not isinstance(value.proposal, PatchProposal):
        return "Patch attempt proposal is not a PatchProposal contract value."
    try:
        proposal_error = patch_proposal_contract_error(value.proposal)
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        return (
            f"Patch attempt proposal validation failed safely: {type(error).__name__}."
        )
    if proposal_error is not None:
        return f"Patch attempt proposal is malformed: {proposal_error}"
    snapshot_error = patch_source_snapshot_contract_error(value.patched_snapshot)
    if snapshot_error is not None:
        return f"Patch attempt snapshot is malformed: {snapshot_error}"
    result = value.reverification_result
    if not isinstance(result, ProjectVerificationResult):
        return "Patch attempt reverification result is not a project contract value."
    try:
        result_error = project_verification_result_contract_error(result)
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        return f"Patch attempt reverification validation failed safely: {type(error).__name__}."
    if result_error is not None:
        return f"Patch attempt reverification result is malformed: {result_error}"

    proposal = value.proposal
    baseline = proposal.baseline_result
    original = proposal.source_snapshot
    patched = value.patched_snapshot
    # Imported here: the shared edit function reads PatchProposal from this
    # package, and a module-level import would close the cycle at load time.
    from ..patched_proposal_content import patched_proposal_content

    expected_content = patched_proposal_content(proposal)
    if expected_content is None:
        return "Patch attempt proposal cannot be applied to its source snapshot."
    if (
        patched.path != original.path
        or patched.sha256 == original.sha256
        or patched.content != expected_content
        or result.config_id != baseline.config_id
        or result.project_input.language_id is not baseline.project_input.language_id
    ):
        return (
            "Patch attempt does not bind the exact proposal application and baseline."
        )

    baseline_modules = {
        item.module_id: item.source_sha256 for item in baseline.project_input.modules
    }
    reverified_modules = {
        item.module_id: item.source_sha256 for item in result.project_input.modules
    }
    expected_modules = dict(baseline_modules)
    expected_modules[proposal.module_id] = patched.sha256
    if reverified_modules != expected_modules:
        return "Patch attempt reverification input is unrelated to the patched project."
    if value.outcome is not patch_attempt_outcome_for_reverification(
        result, baseline, proposal.finding_id
    ):
        return "Patch attempt outcome is not derived from full project reverification."
    try:
        expected_id = patch_attempt_id(
            value.attempt_schema_version,
            proposal.proposal_id,
            patched.sha256,
            value.attempt_number,
            value.outcome.value,
            result.result_id,
        )
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        return f"Patch attempt identity could not be derived safely: {type(error).__name__}."
    if value.attempt_id != expected_id:
        return "Patch attempt identity is inconsistent with its owned fields."
    return None
