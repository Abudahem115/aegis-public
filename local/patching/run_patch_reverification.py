"""Apply and fully reverify one proposal on ephemeral project copies."""

import tempfile
from pathlib import Path, PurePosixPath

from core_engine.parsers import LanguageId
from core_engine.patchers import (
    apply_patch_proposal_to_snapshot,
    create_patch_attempt,
    create_patch_outcome,
)
from core_engine.patchers.contracts import (
    PatchAttempt,
    PatchAttemptOutcome,
    PatchOutcome,
    PatchProposal,
)
from core_engine.patchers.contracts.patch_constants import MAX_PATCH_ATTEMPTS
from local.cli.frontend_result import FrontendResult
from local.cli.pipeline_stage import PipelineStage
from local.cli.rule_policy import RulePolicy
from local.cli.run_project_frontend import run_project_frontend

from .materialize_validated_project import materialize_validated_project


def run_patch_reverification(
    baseline: FrontendResult,
    proposal: PatchProposal,
    relative_path: str,
    rule_policy: RulePolicy = RulePolicy.REVIEWED,
) -> PatchOutcome:
    """Replay discovery through verification until verified or retry exhaustion."""

    patched_snapshot = apply_patch_proposal_to_snapshot(proposal)
    attempts: list[PatchAttempt] = []
    for attempt_number in range(1, MAX_PATCH_ATTEMPTS + 1):
        with tempfile.TemporaryDirectory(prefix="aegis-patch-") as temporary_root:
            materialize_validated_project(baseline, temporary_root)
            target = Path(temporary_root).joinpath(*PurePosixPath(relative_path).parts)
            target.write_bytes(patched_snapshot.content)
            # The replay must run the policy the baseline ran. Re-verifying a
            # development finding under the reviewed rules would not find it
            # again -- because the rule that found it never ran -- and the
            # patch would look verified on a scan that never looked.
            replay = run_project_frontend(
                temporary_root,
                LanguageId.PYTHON,
                PipelineStage.VERIFICATION,
                rule_policy=rule_policy,
            )
        if replay.verification_result is None:
            raise RuntimeError("Patch replay did not produce project verification.")
        attempt = create_patch_attempt(
            proposal,
            patched_snapshot,
            attempt_number,
            replay.verification_result,
        )
        attempts.append(attempt)
        if attempt.outcome in {
            PatchAttemptOutcome.VERIFIED,
            PatchAttemptOutcome.FINDING_REMOVED_COVERAGE_PARTIAL,
        }:
            break
    return create_patch_outcome(proposal, tuple(attempts))
