"""Single restricted host-write boundary for verified, approved patches."""

import os
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from core_engine.exceptions import PatchApplicationDeniedError
from core_engine.patchers import apply_patch_proposal_to_snapshot, create_patch_attempt
from core_engine.patchers.contracts import (
    PatchApprovalDecision,
    PatchApprovalState,
    PatchAttemptOutcome,
    PatchOutcomeState,
    patch_approval_decision_contract_error,
)
from core_engine.patchers.contracts.patch_outcome_state import PENDING_APPROVAL_STATES
from core_engine.validation import validate_file
from local.cli.pipeline_stage import PipelineStage
from local.cli.rule_policy import RulePolicy
from local.cli.run_project_frontend import run_project_frontend

from .applied_patch import AppliedPatch
from .atomic_replace_file import atomic_replace_file
from .frontend_source_set_sha256 import frontend_source_set_sha256
from .functional_test_phase import FunctionalTestPhase
from .functional_test_result import FunctionalTestResult
from .functional_test_status import FunctionalTestStatus
from .patch_qualification import PatchQualification
from .patch_qualification_contract_error import patch_qualification_contract_error
from .patch_qualification_state import PatchQualificationState
from .run_docker_functional_test import run_docker_functional_test


def apply_approved_patch(
    project_root: str,
    relative_path: str,
    qualification: PatchQualification,
    approval: PatchApprovalDecision,
    functional_test_runner: Callable[
        ..., FunctionalTestResult
    ] = run_docker_functional_test,
    rule_policy: RulePolicy = RulePolicy.REVIEWED,
) -> AppliedPatch:
    """Write, rescan, retest, and roll back unless every final gate passes."""

    contract_error = patch_approval_decision_contract_error(approval)
    qualification_error = patch_qualification_contract_error(qualification)
    if (
        contract_error is not None
        or qualification_error is not None
        or qualification.state is not PatchQualificationState.QUALIFIED
        or approval.decision is not PatchApprovalState.APPROVED
        or approval.outcome.state not in PENDING_APPROVAL_STATES
        or approval.outcome != qualification.outcome
    ):
        raise PatchApplicationDeniedError(
            "Local patch write requires qualified evidence and a matching approval.",
            qualification_error
            or contract_error
            or "The reviewer did not approve this exact qualification outcome.",
        )
    root = Path(project_root).resolve(strict=True)
    if os.path.normcase(str(root)) != qualification.project_root:
        raise PatchApplicationDeniedError(
            "Qualified patch belongs to a different project root.",
            qualification.project_root,
        )
    normalized = PurePosixPath(relative_path)
    if (
        normalized.is_absolute()
        or ".." in normalized.parts
        or relative_path != qualification.relative_path
    ):
        raise PatchApplicationDeniedError(
            "Patch target path is unsafe or differs from the qualified path.",
            relative_path,
        )
    target = root.joinpath(*normalized.parts)
    resolved_target = target.resolve(strict=True)
    if os.path.commonpath((str(root), str(resolved_target))) != str(root) or any(
        path.is_symlink() for path in (target, *target.parents) if path != root
    ):
        raise PatchApplicationDeniedError(
            "Patch target escaped the project root or traversed a symbolic link.",
            str(resolved_target),
        )
    proposal = approval.outcome.proposal
    if os.path.normcase(
        os.path.realpath(proposal.source_snapshot.path)
    ) != os.path.normcase(str(resolved_target)):
        raise PatchApplicationDeniedError(
            "Approved proposal belongs to a different source path.",
            proposal.source_snapshot.path,
        )
    current = validate_file(resolved_target, root)
    if current.sha256 != proposal.source_sha256:
        raise PatchApplicationDeniedError(
            "Source changed after analysis; refusing a stale patch.",
            f"expected={proposal.source_sha256}; actual={current.sha256}",
        )
    patched = apply_patch_proposal_to_snapshot(proposal)
    verified_snapshot = approval.outcome.attempts[-1].patched_snapshot
    if patched != verified_snapshot:
        raise PatchApplicationDeniedError(
            "Approved bytes differ from the snapshot that passed reverification.",
            approval.outcome.outcome_id,
        )
    # Both the pre-write check and the final rescan run the policy the
    # proposal was qualified under. A rescan under different rules would be
    # answering a different question than the one the patch was made for.
    current_frontend = run_project_frontend(
        str(root),
        qualification.language_id,
        PipelineStage.VERIFICATION,
        rule_policy=rule_policy,
    )
    current_source_set_sha256 = frontend_source_set_sha256(current_frontend)
    if current_source_set_sha256 != qualification.baseline_source_set_sha256:
        raise PatchApplicationDeniedError(
            "Project source set changed after functional qualification.",
            (
                f"expected={qualification.baseline_source_set_sha256}; "
                f"actual={current_source_set_sha256}"
            ),
        )
    prewrite_test = functional_test_runner(
        FunctionalTestPhase.PATCHED,
        str(root),
        qualification.baseline_test.image_id,
        relative_path,
        patched.content,
    )
    if (
        prewrite_test.status is not FunctionalTestStatus.PASSED
        or prewrite_test.image_id != qualification.baseline_test.image_id
        or prewrite_test.runner_id != qualification.baseline_test.runner_id
        or prewrite_test.behavior_contract_sha256
        != qualification.baseline_test.behavior_contract_sha256
    ):
        raise PatchApplicationDeniedError(
            "Patch failed its immediate pre-write functional test.",
            f"status={prewrite_test.status.value}; detail={prewrite_test.detail}",
        )
    atomic_replace_file(resolved_target, patched.content)
    final_result_id = ""
    final_test: FunctionalTestResult | None = None
    try:
        written = validate_file(resolved_target, root)
        if written.sha256 != patched.sha256:
            raise PatchApplicationDeniedError(
                "Atomic patch replacement did not preserve the verified digest.",
                f"expected={patched.sha256}; actual={written.sha256}",
            )
        final_frontend = run_project_frontend(
            str(root),
            qualification.language_id,
            PipelineStage.VERIFICATION,
            rule_policy=rule_policy,
        )
        if (
            frontend_source_set_sha256(final_frontend)
            != qualification.patched_source_set_sha256
        ):
            raise PatchApplicationDeniedError(
                "Final project source set differs from the qualified patched state.",
                qualification.qualification_id,
            )
        if final_frontend.verification_result is None:
            raise PatchApplicationDeniedError(
                "Final project scan did not produce verification evidence.",
                qualification.qualification_id,
            )
        final_attempt = create_patch_attempt(
            proposal,
            patched,
            1,
            final_frontend.verification_result,
        )
        # The final scan must be at least as strong as the evidence that was
        # approved: a verified approval needs a verified final scan; a
        # partial-coverage approval needs no finding and nothing partial but
        # coverage accounting.
        accepted_final = (
            {PatchAttemptOutcome.VERIFIED}
            if approval.outcome.state is PatchOutcomeState.VERIFIED_PENDING_APPROVAL
            else {
                PatchAttemptOutcome.VERIFIED,
                PatchAttemptOutcome.FINDING_REMOVED_COVERAGE_PARTIAL,
            }
        )
        if final_attempt.outcome not in accepted_final:
            raise PatchApplicationDeniedError(
                "Final project scan no longer verifies the applied patch.",
                final_attempt.outcome.value,
            )
        final_result_id = final_frontend.verification_result.result_id
        final_test = functional_test_runner(
            FunctionalTestPhase.FINAL,
            str(root),
            qualification.baseline_test.image_id,
        )
        if (
            final_test.status is not FunctionalTestStatus.PASSED
            or final_test.image_id != qualification.baseline_test.image_id
            or final_test.runner_id != qualification.baseline_test.runner_id
            or final_test.behavior_contract_sha256
            != qualification.baseline_test.behavior_contract_sha256
        ):
            raise PatchApplicationDeniedError(
                "Final written project failed functional verification.",
                f"status={final_test.status.value}; detail={final_test.detail}",
            )
        stable_written = validate_file(resolved_target, root)
        if stable_written.sha256 != patched.sha256:
            raise PatchApplicationDeniedError(
                "Patch target changed during final verification.",
                f"expected={patched.sha256}; actual={stable_written.sha256}",
            )
    except Exception as error:
        rollback_source = validate_file(resolved_target, root)
        if rollback_source.sha256 != patched.sha256:
            raise PatchApplicationDeniedError(
                "Final verification failed and concurrent target change prevented safe rollback.",
                f"{type(error).__name__}: {error}",
            ) from error
        atomic_replace_file(resolved_target, current.content)
        restored = validate_file(resolved_target, root)
        if restored.sha256 != current.sha256:
            raise PatchApplicationDeniedError(
                "Final verification failed and automatic rollback did not restore the source.",
                f"expected={current.sha256}; actual={restored.sha256}",
            ) from error
        raise PatchApplicationDeniedError(
            "Final patch verification failed; original source bytes were restored.",
            f"{type(error).__name__}: {error}",
        ) from error
    return AppliedPatch(
        path=str(resolved_target),
        before_sha256=current.sha256,
        after_sha256=written.sha256,
        proposal_id=proposal.proposal_id,
        decision_id=approval.decision_id,
        reviewer_id=approval.reviewer_id,
        final_verification_result_id=final_result_id,
        final_functional_test_status=final_test.status.value,
        functional_test_image_id=final_test.image_id,
        rollback_performed=False,
    )
