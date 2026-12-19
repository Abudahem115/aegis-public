"""Steps 17 to 19 for one finding: tests, the person's decision, and the write."""

from collections.abc import Callable
from functools import partial

from core_engine.exceptions import PatchApplicationDeniedError
from core_engine.patchers.contracts import PatchApprovalState
from local.patching import (
    apply_approved_patch,
    create_local_patch_approval,
    qualify_patch_for_application,
)
from local.patching.functional_test_result import FunctionalTestResult
from local.patching.functional_test_status import FunctionalTestStatus
from local.patching.local_patch_run import LocalPatchRun
from local.patching.patch_evaluation import PatchEvaluation
from local.patching.patch_qualification_state import PatchQualificationState
from local.patching.run_docker_functional_test import run_docker_functional_test

from .describe_functional_test_stop import describe_functional_test_stop
from .finding_repair_outcome import FindingRepairOutcome
from .offer_temporary_behavior_examples import offer_temporary_behavior_examples
from .recording_prompt import RecordingPrompt
from .rule_policy import RulePolicy
from .sanitize_terminal_value import sanitize_terminal_value
from .walk_terminal_style import WalkTerminalStyle


def qualify_approve_and_write(
    run: LocalPatchRun,
    evaluation: PatchEvaluation,
    coverage_partial: bool,
    test_image: str,
    rule_policy: RulePolicy,
    style: WalkTerminalStyle,
    functional_test_runner: Callable[..., FunctionalTestResult],
    prompt: Callable[[str], str],
) -> FindingRepairOutcome:
    """Test, ask, and write one proposal; print each step as it finishes.

    A failure of the project's own tests before the repair, a Docker error, or
    a refused write would stop every later finding as well, so those end the
    walk. A repair whose tests fail, or a person who skips, leaves this file as
    it was and the walk moves on.
    """

    reset, bold, dim = style.reset, style.bold, style.dim
    stop = style.label("[STOP]", style.yellow)
    skip = style.label("[SKIP]", style.yellow)
    passed = style.label("[PASS]", style.green)
    print(
        style.stage(
            17,
            "FUNCTIONAL TESTS",
            style.label("[RUN]", style.cyan),
            "unittests before and after the patch, in Docker "
            f"{sanitize_terminal_value(test_image)}",
        ),
        flush=True,
    )
    qualification = qualify_patch_for_application(
        run.baseline,
        evaluation,
        test_image,
        functional_test_runner,
    )
    if (
        functional_test_runner is run_docker_functional_test
        and qualification.baseline_test.status is FunctionalTestStatus.NOT_RUN
        and not qualification.baseline_test.tests_discovered
    ):
        contract = offer_temporary_behavior_examples(evaluation, prompt)
        if contract is not None:
            functional_test_runner = partial(
                run_docker_functional_test, behavior_contract=contract
            )
            qualification = qualify_patch_for_application(
                run.baseline, evaluation, test_image, functional_test_runner
            )
    baseline_test = qualification.baseline_test
    patched_test = qualification.patched_test
    tests = (
        f"baseline {baseline_test.status.value}, patched {patched_test.status.value}"
    )
    if qualification.state is not PatchQualificationState.QUALIFIED:
        baseline_failed = (
            qualification.state is PatchQualificationState.BASELINE_NOT_PASSED
        )
        failed_test = baseline_test if baseline_failed else patched_test
        ends_walk = (
            baseline_failed or failed_test.status is FunctionalTestStatus.ERROR
        )
        reason = describe_functional_test_stop(failed_test, baseline_failed)
        lines = [style.stage(17, "FUNCTIONAL TESTS", stop if ends_walk else skip, tests)]
        lines.extend(
            f"      {dim}{sanitize_terminal_value(line)}{reset}"
            for line in failed_test.detail.splitlines()[-3:]
        )
        if ends_walk:
            lines.extend(style.stopped(reason))
            print("\n".join(lines), flush=True)
            return FindingRepairOutcome.STOPPED
        lines.append(f"      {reason} This file was left unchanged.")
        print("\n".join(lines), flush=True)
        return FindingRepairOutcome.NOT_REPAIRED

    print(
        "\n".join(
            [
                style.stage(
                    17,
                    "FUNCTIONAL TESTS",
                    passed,
                    tests,
                ),
                f"      {dim}Docker image  {sanitize_terminal_value(baseline_test.image_id)}{reset}",
                *style.heading("APPROVAL CHECK"),
                "  PATCHED SCAN  finding removed in the temporary copy",
                (
                    f"  COVERAGE      {bold}{style.yellow}PARTIAL{reset}  "
                    "family coverage is not proven complete"
                    if coverage_partial
                    else f"  COVERAGE      {bold}{style.green}COMPLETE{reset}"
                ),
                f"  DOCKER TESTS  {tests}",
                style.stage(
                    18,
                    "HUMAN APPROVAL",
                    style.label("[WAIT]", style.cyan),
                    "type the phrase below exactly, or press Enter to skip",
                ),
            ]
        ),
        flush=True,
    )
    recording = RecordingPrompt(prompt)
    approval = create_local_patch_approval(qualification, recording)
    if approval.decision is not PatchApprovalState.APPROVED:
        summary = (
            "skipped; this file was left unchanged"
            if not recording.answer.strip()
            else "the phrase did not match; this file was left unchanged"
        )
        print(style.stage(18, "HUMAN APPROVAL", skip, summary), flush=True)
        return FindingRepairOutcome.SKIPPED

    try:
        receipt = apply_approved_patch(
            run.baseline.project_root,
            evaluation.relative_path,
            qualification,
            approval,
            functional_test_runner,
            rule_policy=rule_policy,
        )
    except PatchApplicationDeniedError as error:
        lines = [
            style.stage(18, "HUMAN APPROVAL", passed, "approved"),
            style.stage(19, "WRITE", stop, sanitize_terminal_value(error.message)),
        ]
        if error.details:
            lines.append(f"      {dim}{sanitize_terminal_value(error.details)}{reset}")
        lines.extend(
            style.stopped(
                "The write was refused or rolled back, so the walk ends here "
                "before touching another file."
            )
        )
        print("\n".join(lines), flush=True)
        return FindingRepairOutcome.STOPPED

    print(
        "\n".join(
            [
                style.stage(
                    18,
                    "HUMAN APPROVAL",
                    passed,
                    f"approved by {sanitize_terminal_value(approval.reviewer_id)}",
                ),
                style.stage(
                    19,
                    "WRITE",
                    passed,
                    f"{sanitize_terminal_value(evaluation.relative_path)} replaced "
                    "atomically",
                ),
                f"      before       {receipt.before_sha256}",
                f"      after        {receipt.after_sha256}",
                (
                    "      final scan   finding gone, nothing new; coverage partial"
                    if coverage_partial
                    else "      final scan   complete, finding gone, nothing new"
                ),
                f"        result id   {dim}{sanitize_terminal_value(receipt.final_verification_result_id)}{reset}",
                (
                    "      final tests  "
                    f"{sanitize_terminal_value(receipt.final_functional_test_status)}"
                ),
                f"        image id    {dim}{sanitize_terminal_value(receipt.functional_test_image_id)}{reset}",
                (
                    f"  {bold}{style.yellow}DONE, COVERAGE PARTIAL{reset}  "
                    "the finding is no longer reported and the tests passed.\n"
                    "      Family coverage remains partial; approval did not prove completeness."
                    if coverage_partial
                    else f"  {bold}{style.green}DONE{reset}  the finding is no longer "
                    "reported, the tests passed, and a person approved the write."
                ),
            ]
        ),
        flush=True,
    )
    return FindingRepairOutcome.REPAIRED
