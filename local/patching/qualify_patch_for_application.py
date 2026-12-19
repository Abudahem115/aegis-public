"""Combine security replay with isolated before/after application tests."""

import os
from collections.abc import Callable
from pathlib import Path

from core_engine.exceptions import PatchApplicationDeniedError
from core_engine.patchers import apply_patch_proposal_to_snapshot
from core_engine.patchers.contracts.patch_outcome_state import PENDING_APPROVAL_STATES

from .create_functional_test_result import create_functional_test_result
from .create_patch_qualification import create_patch_qualification
from .frontend_source_set_sha256 import frontend_source_set_sha256
from .functional_test_phase import FunctionalTestPhase
from .functional_test_result import FunctionalTestResult
from .functional_test_status import FunctionalTestStatus
from .patch_evaluation import PatchEvaluation
from .patch_qualification import PatchQualification
from .patched_frontend_source_set_sha256 import patched_frontend_source_set_sha256
from .run_docker_functional_test import run_docker_functional_test


def qualify_patch_for_application(
    baseline: object,
    evaluation: PatchEvaluation,
    image_reference: str,
    functional_test_runner: Callable[
        ..., FunctionalTestResult
    ] = run_docker_functional_test,
) -> PatchQualification:
    """Require passing baseline and temporary-patch tests on one resolved image."""

    from local.cli.frontend_result import FrontendResult

    if not isinstance(baseline, FrontendResult):
        raise PatchApplicationDeniedError(
            "Patch qualification requires an owned front-end baseline.",
            type(baseline).__name__,
        )
    if evaluation.outcome.state not in PENDING_APPROVAL_STATES:
        raise PatchApplicationDeniedError(
            "Functional qualification requires a pending-approval patch outcome.",
            evaluation.outcome.outcome_id,
        )
    root = os.path.normcase(str(Path(baseline.project_root).resolve(strict=True)))
    patched_snapshot = apply_patch_proposal_to_snapshot(evaluation.outcome.proposal)
    baseline_digest = frontend_source_set_sha256(baseline)
    patched_digest = patched_frontend_source_set_sha256(
        baseline,
        evaluation.relative_path,
        patched_snapshot.sha256,
    )
    baseline_test = functional_test_runner(
        FunctionalTestPhase.BASELINE,
        root,
        image_reference,
    )
    if baseline_test.status is FunctionalTestStatus.PASSED:
        patched_test = functional_test_runner(
            FunctionalTestPhase.PATCHED,
            root,
            baseline_test.image_id,
            evaluation.relative_path,
            patched_snapshot.content,
        )
    else:
        patched_test = create_functional_test_result(
            FunctionalTestPhase.PATCHED,
            FunctionalTestStatus.NOT_RUN,
            image_reference,
            baseline_test.image_id,
            None,
            False,
            0.0,
            "Patched tests were skipped because the baseline did not pass.",
        )
    return create_patch_qualification(
        root,
        baseline.language_id,
        evaluation.relative_path,
        baseline_digest,
        patched_digest,
        evaluation.outcome,
        baseline_test,
        patched_test,
    )
