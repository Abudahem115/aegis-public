"""Execute patch preview and the single explicit interactive write path."""

import argparse
import json
import sys

from core_engine.exceptions import PatchApplicationDeniedError
from core_engine.parsers import LanguageId
from core_engine.patchers.contracts import PatchApprovalState
from core_engine.patchers.contracts.patch_outcome_state import PENDING_APPROVAL_STATES
from local.docker.docker_daemon_state import DockerDaemonState
from local.docker.ensure_docker_daemon_running import ensure_docker_daemon_running
from local.patching import (
    apply_approved_patch,
    create_local_patch_approval,
    qualify_patch_for_application,
    run_patch_preview,
)
from local.patching.patch_evaluation import PatchEvaluation
from local.patching.patch_qualification_state import PatchQualificationState

from .describe_functional_test_stop import describe_functional_test_stop
from .exit_code import ExitCode
from .patch_run_to_dict import patch_run_to_dict
from .render_patch_qualification import render_patch_qualification
from .render_patch_report import render_patch_report
from .rule_policy import RulePolicy
from .terminal_supports_color import terminal_supports_color


def run_patch_command(arguments: argparse.Namespace) -> int:
    """Preview by default; apply one verified proposal only after exact HITL approval."""

    rule_policy = RulePolicy(arguments.rule_policy)
    run = run_patch_preview(
        arguments.project,
        LanguageId(arguments.language),
        arguments.limit,
        rule_policy,
    )
    report = patch_run_to_dict(run)
    use_color = terminal_supports_color(arguments.color, sys.stdout)
    if arguments.output_format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(render_patch_report(report, use_color))
    apply_index = arguments.apply_index
    if apply_index is None:
        verification = run.baseline.verification_result
        local_findings = (
            verification.verification_result.findings
            if verification is not None and verification.verification_result is not None
            else ()
        )
        finding_count = len(local_findings) + (
            len(verification.findings) if verification is not None else 0
        )
        return int(
            ExitCode.SUCCESS if finding_count == 0 else ExitCode.FINDINGS_PRESENT
        )
    if (
        arguments.output_format != "text"
        or not sys.stdin.isatty()
        or not sys.stdout.isatty()
    ):
        raise PatchApplicationDeniedError(
            "Patch application requires an interactive text terminal.",
            "JSON and redirected invocations are preview-only.",
        )
    if not isinstance(apply_index, int) or isinstance(apply_index, bool):
        raise PatchApplicationDeniedError(
            "Selected patch proposal index is malformed.",
            repr(apply_index),
        )
    if apply_index > len(run.evaluations):
        raise PatchApplicationDeniedError(
            "Selected patch proposal index does not exist.",
            f"Requested index: {apply_index}.",
        )
    evaluation: PatchEvaluation = run.evaluations[apply_index - 1]
    if evaluation.outcome.state not in PENDING_APPROVAL_STATES:
        raise PatchApplicationDeniedError(
            "Selected proposal did not reach a pending-approval state.",
            evaluation.outcome.outcome_id,
        )
    docker = ensure_docker_daemon_running(print)
    if docker.state is DockerDaemonState.NOT_RUNNING:
        raise PatchApplicationDeniedError(
            "Docker is not running, so the project's tests could not run.",
            f"{docker.detail} Start Docker Desktop, wait until it reports that the "
            "engine is running, and run the same command again.",
        )
    qualification = qualify_patch_for_application(
        run.baseline,
        evaluation,
        arguments.test_image,
    )
    print(render_patch_qualification(qualification))
    if qualification.state is not PatchQualificationState.QUALIFIED:
        baseline_failed = (
            qualification.state is PatchQualificationState.BASELINE_NOT_PASSED
        )
        raise PatchApplicationDeniedError(
            "Selected proposal did not pass functional qualification.",
            (
                f"baseline={qualification.baseline_test.status.value}; "
                f"patched={qualification.patched_test.status.value}. "
                + describe_functional_test_stop(
                    qualification.baseline_test
                    if baseline_failed
                    else qualification.patched_test,
                    baseline_failed,
                )
            ),
        )
    approval = create_local_patch_approval(qualification)
    if approval.decision is not PatchApprovalState.APPROVED:
        print("Patch rejected. No project file was modified.")
        return int(ExitCode.FINDINGS_PRESENT)
    receipt = apply_approved_patch(
        run.baseline.project_root,
        evaluation.relative_path,
        qualification,
        approval,
        rule_policy=rule_policy,
    )
    print(
        "Patch applied atomically.\n"
        f"  file   {receipt.path}\n"
        f"  before {receipt.before_sha256}\n"
        f"  after  {receipt.after_sha256}\n"
        f"  reviewer {receipt.reviewer_id}"
        f"\n  final scan {receipt.final_verification_result_id}"
        f"\n  functional {receipt.final_functional_test_status}"
        f"\n  image {receipt.functional_test_image_id}"
    )
    return int(ExitCode.SUCCESS)
