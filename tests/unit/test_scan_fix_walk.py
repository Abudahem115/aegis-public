"""`aegis scan --fix`: the analysis layers, repair, approval, write -- and each stop."""

import argparse
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from core_engine.parsers import LanguageId
from local.cli.build_argument_parser import build_argument_parser
from local.cli.exit_code import ExitCode
from local.cli.main import main
from local.cli.pipeline_stage import PipelineStage
from local.cli.render_layer_trace import render_layer_trace
from local.cli.render_repair_overview import render_repair_overview
from local.cli.rule_policy import RulePolicy
from local.cli.run_project_frontend import run_project_frontend
from local.cli.run_scan_fix import run_scan_fix
from local.patching.create_functional_test_result import (
    create_functional_test_result,
)
from local.patching.functional_test_phase import FunctionalTestPhase
from local.patching.functional_test_result import FunctionalTestResult
from local.patching.functional_test_status import FunctionalTestStatus

VULNERABLE = "import os\ndef run():\n    command = input()\n    os.system(command)\n"
CLEAN = "def run():\n    return 1 + 2\n"
OUT_OF_RANGE = (
    "def second():\n"
    "    queue = []\n"
    "    queue.append(input())\n"
    "    queue.append(input())\n"
    "    queue.pop(0)\n"
    "    return str(queue[1])\n"
)


class InteractiveStringIO(StringIO):
    def isatty(self) -> bool:
        return True


class _FunctionalTestRunner:
    def __init__(self, failing_phase: FunctionalTestPhase | None = None) -> None:
        self.failing_phase = failing_phase
        self.phases: list[FunctionalTestPhase] = []

    def __call__(
        self,
        phase: FunctionalTestPhase,
        _project_root: str,
        image_reference: str,
        _relative_path: str | None = None,
        _replacement_content: bytes | None = None,
    ) -> FunctionalTestResult:
        self.phases.append(phase)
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
            "FAILED (failures=1)" if failed else "OK",
        )


def _fix_arguments(project: str, *extra: str) -> argparse.Namespace:
    return build_argument_parser().parse_args(
        ["--color", "never", "scan", project, "--fix", *extra]
    )


def _approve(message: str) -> str:
    return message.splitlines()[1]


def _never(_message: str) -> str:
    raise AssertionError("the approval prompt must not be shown")


class ScanFixWalkTests(unittest.TestCase):
    def test_prompted_repair_starts_with_a_short_honest_recheck(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            Path(root, "app.py").write_text(VULNERABLE, encoding="utf-8")
            frontend = run_project_frontend(
                root, LanguageId.PYTHON, PipelineStage.VERIFICATION
            )
            overview = render_repair_overview(frontend, RulePolicy.REVIEWED)
        self.assertIn("SCAN AND FIX / REPAIR BASELINE", overview)
        self.assertIn("FINDINGS    1", overview)
        self.assertIn("COVERAGE", overview)
        self.assertIn("[FINDINGS DETECTED]", overview)
        self.assertNotIn("LAYER 1", overview)

    def test_trace_shows_five_layers_and_the_witnessed_finding(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            Path(root, "app.py").write_text(VULNERABLE, encoding="utf-8")
            frontend = run_project_frontend(
                root, LanguageId.PYTHON, PipelineStage.VERIFICATION
            )

            text = render_layer_trace(frontend, RulePolicy.REVIEWED)

        for layer in range(1, 6):
            self.assertIn(f"LAYER {layer} ", text)
        self.assertIn("CWE-78", text)
        self.assertIn("app.py:4:5", text)
        # A finding's candidate reached the solver: never "no candidate".
        self.assertRegex(text, r"CANDIDATES +\[RUN\] +1 carried to the solver")
        self.assertRegex(text, r"PATH CONSTRAINT .*feeds its violation constraint")
        self.assertRegex(text, r"VIOLATION .*\b1 sat, 0 unsat, 0 unknown\b")
        self.assertIn("[FINDINGS DETECTED]", text)

    def test_clean_project_ends_after_analysis_without_running_tests(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            Path(root, "app.py").write_text(CLEAN, encoding="utf-8")
            runner = _FunctionalTestRunner()
            stdout = StringIO()

            with redirect_stdout(stdout):
                exit_code = run_scan_fix(_fix_arguments(root), runner, _never)

        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertIn("[NO FINDINGS DETECTED]", stdout.getvalue())
        self.assertIn("no finding to repair", stdout.getvalue())
        self.assertEqual(runner.phases, [])

    def test_finding_without_a_strategy_is_passed_over_at_proposals(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            target.write_text(OUT_OF_RANGE, encoding="utf-8")
            runner = _FunctionalTestRunner()
            stdout = StringIO()

            with redirect_stdout(stdout):
                exit_code = run_scan_fix(
                    _fix_arguments(root, "--rule-policy", "development"),
                    runner,
                    _never,
                )

            self.assertEqual(target.read_text(encoding="utf-8"), OUT_OF_RANGE)
        self.assertEqual(exit_code, ExitCode.FINDINGS_PRESENT)
        self.assertRegex(
            stdout.getvalue(), r"PROPOSALS +\[SKIP\] +no repair strategy exists for CWE-125"
        )
        self.assertIn("no repair strategy 1", stdout.getvalue())
        self.assertIn("No project file was modified.", stdout.getvalue())
        self.assertEqual(runner.phases, [])

    def test_approved_walk_writes_rescans_and_retests(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            target.write_text(VULNERABLE, encoding="utf-8")
            runner = _FunctionalTestRunner()
            stdout = InteractiveStringIO()

            with patch("sys.stdin", InteractiveStringIO()), redirect_stdout(stdout):
                exit_code = run_scan_fix(_fix_arguments(root), runner, _approve)

            written = target.read_text(encoding="utf-8")
            replay = run_project_frontend(
                root, LanguageId.PYTHON, PipelineStage.VERIFICATION
            )

        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertIn("    None\n", written)
        self.assertEqual(
            runner.phases,
            [
                FunctionalTestPhase.BASELINE,
                FunctionalTestPhase.PATCHED,
                FunctionalTestPhase.PATCHED,
                FunctionalTestPhase.FINAL,
            ],
        )
        output = stdout.getvalue()
        self.assertIn("APPROVAL CHECK", output)
        self.assertIn("PATCHED SCAN  finding removed", output)
        self.assertIn("BEFORE  os.system(command)", output)
        self.assertIn("AFTER", output)
        for step in ("PROPOSALS", "RE-VERIFICATION", "FUNCTIONAL TESTS"):
            self.assertRegex(output, rf"{step} +\[PASS\]")
        self.assertRegex(output, r"WRITE +\[PASS\]")
        self.assertIn("DONE", output)
        assert replay.verification_result is not None
        self.assertEqual(replay.verification_result.findings, ())
        assert replay.verification_result.verification_result is not None
        self.assertEqual(replay.verification_result.verification_result.findings, ())

    def test_failing_patched_tests_leave_the_file_before_the_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            target.write_text(VULNERABLE, encoding="utf-8")
            stdout = InteractiveStringIO()

            with patch("sys.stdin", InteractiveStringIO()), redirect_stdout(stdout):
                exit_code = run_scan_fix(
                    _fix_arguments(root),
                    _FunctionalTestRunner(FunctionalTestPhase.PATCHED),
                    _never,
                )

            self.assertEqual(target.read_text(encoding="utf-8"), VULNERABLE)
        self.assertEqual(exit_code, ExitCode.FINDINGS_PRESENT)
        self.assertRegex(
            stdout.getvalue(), r"FUNCTIONAL TESTS +\[SKIP\] +baseline passed, patched failed"
        )
        self.assertIn("not repaired 1", stdout.getvalue())
        self.assertIn("No project file was modified.", stdout.getvalue())

    def test_a_wrong_phrase_never_writes(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            target.write_text(VULNERABLE, encoding="utf-8")
            runner = _FunctionalTestRunner()
            stdout = InteractiveStringIO()

            with patch("sys.stdin", InteractiveStringIO()), redirect_stdout(stdout):
                exit_code = run_scan_fix(
                    _fix_arguments(root), runner, lambda _message: "APPLY"
                )

            self.assertEqual(target.read_text(encoding="utf-8"), VULNERABLE)
        self.assertEqual(exit_code, ExitCode.FINDINGS_PRESENT)
        self.assertIn("the phrase did not match", stdout.getvalue())
        self.assertNotIn(FunctionalTestPhase.FINAL, runner.phases)

    def test_redirected_walk_stops_before_docker(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            target.write_text(VULNERABLE, encoding="utf-8")
            stdout = StringIO()
            stderr = StringIO()

            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(["scan", root, "--fix"])

            self.assertEqual(target.read_text(encoding="utf-8"), VULNERABLE)
        self.assertEqual(exit_code, ExitCode.PATCH_ERROR)
        self.assertIn("SECURITY VERIFIED", stdout.getvalue())
        self.assertNotIn("FUNCTIONAL TESTS", stdout.getvalue())
        self.assertIn("interactive text terminal", stderr.getvalue())

    def test_options_that_change_the_boundary_are_refused_not_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            target.write_text(VULNERABLE, encoding="utf-8")
            for extra in (
                ["--format", "json"],
                ["--isolation", "container"],
                ["--exclude", "tests"],
                ["--changed-only"],
            ):
                with self.subTest(extra=extra):
                    stdout = StringIO()
                    stderr = StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        exit_code = main(["scan", root, "--fix", *extra])

                    self.assertEqual(exit_code, ExitCode.PATCH_ERROR)
                    self.assertIn("--fix cannot be combined with", stderr.getvalue())
                    self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(target.read_text(encoding="utf-8"), VULNERABLE)

    def test_scan_without_fix_stays_read_only(self) -> None:
        arguments = build_argument_parser().parse_args(["scan", "."])

        self.assertFalse(arguments.fix)


if __name__ == "__main__":
    unittest.main()
