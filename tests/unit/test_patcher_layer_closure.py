"""End-to-end closure tests for deterministic preview, HITL, and local write."""

import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from subprocess import CompletedProcess

from core_engine.exceptions import PatchApplicationDeniedError
from core_engine.parsers import LanguageId
from core_engine.patchers.contracts import (
    PatchApprovalState,
    PatchAttemptOutcome,
    PatchOutcomeState,
)
from local.cli.main import main
from local.cli.pipeline_stage import PipelineStage
from local.cli.run_project_frontend import run_project_frontend
from local.patching import (
    apply_approved_patch,
    create_local_patch_approval,
    qualify_patch_for_application,
    run_patch_preview,
)
from local.patching.create_functional_test_result import (
    create_functional_test_result,
)
from local.patching.functional_test_phase import FunctionalTestPhase
from local.patching.functional_test_result import FunctionalTestResult
from local.patching.functional_test_status import FunctionalTestStatus
from local.patching.patch_qualification_state import PatchQualificationState
from local.patching.run_docker_functional_test import run_docker_functional_test


class _FunctionalTestRunner:
    def __init__(self, failing_phase: FunctionalTestPhase | None = None) -> None:
        self.failing_phase = failing_phase

    def __call__(
        self,
        phase: FunctionalTestPhase,
        _project_root: str,
        image_reference: str,
        _relative_path: str | None = None,
        _replacement_content: bytes | None = None,
    ) -> FunctionalTestResult:
        image_id = (
            image_reference
            if image_reference.startswith("sha256:")
            else f"sha256:{'a' * 64}"
        )
        failed = phase is self.failing_phase
        return create_functional_test_result(
            phase,
            FunctionalTestStatus.FAILED if failed else FunctionalTestStatus.PASSED,
            image_reference,
            image_id,
            1 if failed else 0,
            True,
            0.01,
            "fixture failure" if failed else "fixture pass",
        )


class _DockerLifecycleFixture:
    def __init__(self) -> None:
        self.commands: list[list[str]] = []

    def __call__(
        self,
        command: list[str],
        **_kwargs: object,
    ) -> CompletedProcess[str]:
        self.commands.append(command)
        if command[1:3] == ["context", "inspect"]:
            stdout = '"npipe:////./pipe/docker_engine"'
        elif command[1:3] == ["image", "inspect"]:
            stdout = '{"Id":"sha256:' + ("b" * 64) + '","Os":"linux"}'
        elif command[1:3] == ["container", "wait"]:
            stdout = "0\n"
        elif command[1:3] == ["container", "inspect"]:
            stdout = '{"ExitCode":0,"OOMKilled":false,"Error":""}'
        else:
            stdout = "fixture\n"
        return CompletedProcess(command, 0, stdout, "")


class PatcherLayerClosureTests(unittest.TestCase):
    def test_local_cwe78_containment_reverifies_complete(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            target.write_text(
                "import os\ndef run():\n    command = input()\n    os.system(command)\n",
                encoding="utf-8",
            )

            run = run_patch_preview(root, LanguageId.PYTHON, 10)

            self.assertEqual(len(run.evaluations), 1)
            outcome = run.evaluations[0].outcome
            self.assertIs(outcome.state, PatchOutcomeState.VERIFIED_PENDING_APPROVAL)
            self.assertIs(outcome.attempts[-1].outcome, PatchAttemptOutcome.VERIFIED)
            self.assertEqual(outcome.proposal.replacement_source, "None")

    def test_local_cwe94_containment_reverifies_complete(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            Path(root, "app.py").write_text(
                "def run():\n    expression = input()\n    return eval(expression)\n",
                encoding="utf-8",
            )

            run = run_patch_preview(root, LanguageId.PYTHON, 10)

            self.assertEqual(len(run.evaluations), 1)
            self.assertEqual(run.evaluations[0].outcome.proposal.cwe_id, "CWE-94")
            self.assertIs(
                run.evaluations[0].outcome.state,
                PatchOutcomeState.VERIFIED_PENDING_APPROVAL,
            )

    def test_interprocedural_cwe78_containment_reverifies_complete(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            Path(root, "app.py").write_text(
                "import subprocess\n"
                "def target(command):\n"
                "    subprocess.run(command, shell=True)\n\n"
                "def entry(value):\n"
                "    target(value)\n\n"
                "entry(input())\n",
                encoding="utf-8",
            )

            run = run_patch_preview(root, LanguageId.PYTHON, 10)

            self.assertEqual(len(run.evaluations), 1)
            self.assertIs(
                run.evaluations[0].outcome.state,
                PatchOutcomeState.VERIFIED_PENDING_APPROVAL,
            )

    def test_exact_phrase_approval_applies_verified_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            target.write_text(
                "import os\ndef run():\n    command = input()\n    os.system(command)\n",
                encoding="utf-8",
            )
            run = run_patch_preview(root, LanguageId.PYTHON, 10)
            evaluation = run.evaluations[0]
            test_runner = _FunctionalTestRunner()
            qualification = qualify_patch_for_application(
                run.baseline,
                evaluation,
                "test-image:local",
                test_runner,
            )
            phrase = f"APPLY {evaluation.outcome.proposal.proposal_id}"
            approval = create_local_patch_approval(
                qualification,
                lambda _message: phrase,
            )

            receipt = apply_approved_patch(
                root,
                evaluation.relative_path,
                qualification,
                approval,
                test_runner,
            )

            self.assertIs(approval.decision, PatchApprovalState.APPROVED)
            self.assertNotEqual(receipt.before_sha256, receipt.after_sha256)
            self.assertIn("    None\n", target.read_text(encoding="utf-8"))
            replay = run_project_frontend(
                root,
                LanguageId.PYTHON,
                PipelineStage.VERIFICATION,
            )
            assert replay.verification_result is not None
            self.assertEqual(replay.verification_result.limitations, ())
            self.assertEqual(replay.verification_result.findings, ())
            assert replay.verification_result.verification_result is not None
            self.assertEqual(
                replay.verification_result.verification_result.findings, ()
            )

    def test_rejected_phrase_never_writes(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            source = "import os\ndef run():\n    os.system(input())\n"
            target.write_text(source, encoding="utf-8")
            evaluation = run_patch_preview(
                root,
                LanguageId.PYTHON,
                10,
            ).evaluations[0]
            baseline = run_project_frontend(
                root,
                LanguageId.PYTHON,
                PipelineStage.VERIFICATION,
            )
            test_runner = _FunctionalTestRunner()
            qualification = qualify_patch_for_application(
                baseline,
                evaluation,
                "test-image:local",
                test_runner,
            )
            approval = create_local_patch_approval(
                qualification,
                lambda _message: "no",
            )

            with self.assertRaises(PatchApplicationDeniedError):
                apply_approved_patch(
                    root,
                    evaluation.relative_path,
                    qualification,
                    approval,
                    test_runner,
                )
            self.assertEqual(target.read_text(encoding="utf-8"), source)

    def test_source_change_after_preview_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            target.write_text(
                "import os\ndef run():\n    os.system(input())\n",
                encoding="utf-8",
            )
            run = run_patch_preview(
                root,
                LanguageId.PYTHON,
                10,
            )
            evaluation = run.evaluations[0]
            test_runner = _FunctionalTestRunner()
            qualification = qualify_patch_for_application(
                run.baseline,
                evaluation,
                "test-image:local",
                test_runner,
            )
            phrase = f"APPLY {evaluation.outcome.proposal.proposal_id}"
            approval = create_local_patch_approval(
                qualification,
                lambda _message: phrase,
            )
            target.write_text("# changed after review\n", encoding="utf-8")

            with self.assertRaises(PatchApplicationDeniedError):
                apply_approved_patch(
                    root,
                    evaluation.relative_path,
                    qualification,
                    approval,
                    test_runner,
                )
            self.assertEqual(
                target.read_text(encoding="utf-8"),
                "# changed after review\n",
            )

    def test_shlex_suggestion_escalates_but_containment_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            Path(root, "app.py").write_text(
                "import os\nimport shlex\ndef run():\n    os.system(input())\n",
                encoding="utf-8",
            )

            run = run_patch_preview(root, LanguageId.PYTHON, 10)

            self.assertEqual(len(run.evaluations), 2)
            self.assertIs(
                run.evaluations[0].outcome.state,
                PatchOutcomeState.ESCALATED_MANUAL,
            )
            self.assertIs(
                run.evaluations[1].outcome.state,
                PatchOutcomeState.VERIFIED_PENDING_APPROVAL,
            )

    def test_cli_json_preview_is_deterministic_and_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            source = "def run():\n    return eval(input())\n"
            target.write_text(source, encoding="utf-8")
            stdout = StringIO()

            with redirect_stdout(stdout):
                exit_code = main(["patch", root, "--format", "json"])

            self.assertEqual(exit_code, 1)
            self.assertIn(
                '"schema_version": "aegis.patch-report/2.0.0"', stdout.getvalue()
            )
            self.assertIn('"security_verified_proposals": 1', stdout.getvalue())
            self.assertEqual(target.read_text(encoding="utf-8"), source)

    def test_functional_regression_blocks_approval_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            source = "import os\ndef run():\n    return os.system(input())\n"
            target.write_text(source, encoding="utf-8")
            run = run_patch_preview(root, LanguageId.PYTHON, 10)
            qualification = qualify_patch_for_application(
                run.baseline,
                run.evaluations[0],
                "test-image:local",
                _FunctionalTestRunner(FunctionalTestPhase.PATCHED),
            )

            self.assertIs(
                qualification.state,
                PatchQualificationState.PATCHED_NOT_PASSED,
            )
            with self.assertRaises(PatchApplicationDeniedError):
                create_local_patch_approval(
                    qualification,
                    lambda _message: "anything",
                )
            self.assertEqual(target.read_text(encoding="utf-8"), source)

    def test_baseline_failure_skips_patched_test_and_blocks_approval(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            Path(root, "app.py").write_text(
                "import os\ndef run():\n    return os.system(input())\n",
                encoding="utf-8",
            )
            run = run_patch_preview(root, LanguageId.PYTHON, 10)
            qualification = qualify_patch_for_application(
                run.baseline,
                run.evaluations[0],
                "test-image:local",
                _FunctionalTestRunner(FunctionalTestPhase.BASELINE),
            )

            self.assertIs(
                qualification.state,
                PatchQualificationState.BASELINE_NOT_PASSED,
            )
            self.assertIs(
                qualification.patched_test.status,
                FunctionalTestStatus.NOT_RUN,
            )
            with self.assertRaises(PatchApplicationDeniedError):
                create_local_patch_approval(qualification, lambda _message: "APPLY")

    def test_forged_functional_qualification_identity_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            Path(root, "app.py").write_text(
                "import os\ndef run():\n    return os.system(input())\n",
                encoding="utf-8",
            )
            run = run_patch_preview(root, LanguageId.PYTHON, 10)
            qualification = qualify_patch_for_application(
                run.baseline,
                run.evaluations[0],
                "test-image:local",
                _FunctionalTestRunner(),
            )
            forged = replace(
                qualification,
                qualification_id=f"patch-qualification:{'0' * 64}",
            )

            with self.assertRaises(PatchApplicationDeniedError):
                create_local_patch_approval(forged, lambda _message: "APPLY")

    def test_final_functional_failure_rolls_back_original_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            source = "import os\ndef run():\n    return os.system(input())\n"
            target.write_text(source, encoding="utf-8")
            run = run_patch_preview(root, LanguageId.PYTHON, 10)
            evaluation = run.evaluations[0]
            qualification = qualify_patch_for_application(
                run.baseline,
                evaluation,
                "test-image:local",
                _FunctionalTestRunner(),
            )
            phrase = f"APPLY {evaluation.outcome.proposal.proposal_id}"
            approval = create_local_patch_approval(
                qualification,
                lambda _message: phrase,
            )

            with self.assertRaisesRegex(
                PatchApplicationDeniedError,
                "original source bytes were restored",
            ):
                apply_approved_patch(
                    root,
                    evaluation.relative_path,
                    qualification,
                    approval,
                    _FunctionalTestRunner(FunctionalTestPhase.FINAL),
                )
            self.assertEqual(target.read_text(encoding="utf-8"), source)

    def test_missing_docker_executable_is_an_error_not_a_pass(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            result = run_docker_functional_test(
                FunctionalTestPhase.BASELINE,
                root,
                "python:3.12-slim",
                docker_executable="definitely-not-a-real-docker-command",
            )

            self.assertIs(result.status, FunctionalTestStatus.ERROR)
            self.assertFalse(result.tests_discovered)

    def test_docker_test_command_enforces_locked_down_runtime_policy(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            fixture = _DockerLifecycleFixture()
            result = run_docker_functional_test(
                FunctionalTestPhase.BASELINE,
                root,
                "python:3.12-slim",
                process_runner=fixture,
            )

            create_command = next(
                command
                for command in fixture.commands
                if command[1:3] == ["container", "create"]
            )
            self.assertIs(result.status, FunctionalTestStatus.PASSED)
            self.assertIn("none", create_command[create_command.index("--network") :])
            self.assertIn("--read-only", create_command)
            self.assertIn("ALL", create_command[create_command.index("--cap-drop") :])
            self.assertIn("no-new-privileges:true", create_command)
            self.assertIn("65534:65534", create_command)
            self.assertIn("--pids-limit", create_command)
            self.assertIn("--memory", create_command)
            self.assertIn("--cpus", create_command)
            self.assertNotIn("--privileged", create_command)

    def test_cli_rejects_noninteractive_apply_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            source = "def run():\n    return eval(input())\n"
            target.write_text(source, encoding="utf-8")
            stdout = StringIO()
            stderr = StringIO()

            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(["patch", root, "--apply", "1"])

            self.assertEqual(exit_code, 7)
            self.assertIn("interactive text terminal", stderr.getvalue())
            self.assertEqual(target.read_text(encoding="utf-8"), source)


if __name__ == "__main__":
    unittest.main()
