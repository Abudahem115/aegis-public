"""`aegis scan --fix` takes findings one at a time: a table, then a decision each."""

import argparse
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from local.cli.build_argument_parser import build_argument_parser
from local.cli.exit_code import ExitCode
from local.cli.run_scan_fix import run_scan_fix
from local.patching.create_functional_test_result import (
    create_functional_test_result,
)
from local.patching.functional_test_phase import FunctionalTestPhase
from local.patching.functional_test_result import FunctionalTestResult
from local.patching.functional_test_status import FunctionalTestStatus

VULNERABLE = "import os\ndef run():\n    command = input()\n    os.system(command)\n"
TWO_IN_ONE_FILE = (
    "import os\n"
    "def first():\n"
    "    command = input()\n"
    "    os.system(command)\n"
    "def second():\n"
    "    command = input()\n"
    "    os.system(command)\n"
)


class InteractiveStringIO(StringIO):
    def isatty(self) -> bool:
        return True


class _Runner:
    def __init__(self) -> None:
        self.phases: list[FunctionalTestPhase] = []

    def __call__(
        self, phase: FunctionalTestPhase, *_arguments: object
    ) -> FunctionalTestResult:
        self.phases.append(phase)
        return create_functional_test_result(
            phase,
            FunctionalTestStatus.PASSED,
            "python:3.12-slim",
            f"sha256:{'a' * 64}",
            0,
            True,
            0.01,
            "OK",
        )


class _Answers:
    """Answer each approval prompt in turn; "approve" types the shown phrase."""

    def __init__(self, *answers: str) -> None:
        self.answers = list(answers)
        self.asked = 0

    def __call__(self, message: str) -> str:
        self.asked += 1
        answer = self.answers.pop(0)
        if answer == "approve":
            return next(
                line for line in message.splitlines() if line.startswith("APPLY ")
            )
        return answer


def _arguments(project: str) -> argparse.Namespace:
    return build_argument_parser().parse_args(
        ["--color", "never", "scan", project, "--fix"]
    )


def _walk(root: str, answers: _Answers) -> tuple[int, str, _Runner]:
    runner = _Runner()
    stdout = InteractiveStringIO()
    with patch("sys.stdin", InteractiveStringIO()), redirect_stdout(stdout):
        exit_code = run_scan_fix(_arguments(root), runner, answers)
    return exit_code, stdout.getvalue(), runner


class ScanFixOneFindingAtATimeTests(unittest.TestCase):
    def test_each_repair_begins_with_the_finding_and_code(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            Path(root, "a.py").write_text(VULNERABLE, encoding="utf-8")
            Path(root, "b.py").write_text(VULNERABLE, encoding="utf-8")

            _code, output, _runner = _walk(root, _Answers("", ""))

        first = output.index("REPAIR 1 OF 2")
        self.assertLess(first, output.index("PROPOSALS", first))
        self.assertRegex(output, r"1  a\.py +4 +CWE-78 +OS command injection +yes")
        self.assertRegex(output, r"1  b\.py +4 +CWE-78 +OS command injection +yes")
        self.assertNotIn("FINDINGS  2 found", output)
        self.assertIn("CODE  os.system(command)", output)

    def test_a_skipped_finding_is_left_and_the_next_one_is_offered(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            first = Path(root, "a.py")
            second = Path(root, "b.py")
            first.write_text(VULNERABLE, encoding="utf-8")
            second.write_text(VULNERABLE, encoding="utf-8")
            answers = _Answers("", "approve")

            exit_code, output, _runner = _walk(root, answers)

            self.assertEqual(first.read_text(encoding="utf-8"), VULNERABLE)
            self.assertNotEqual(second.read_text(encoding="utf-8"), VULNERABLE)
        self.assertEqual(answers.asked, 2)
        self.assertEqual(exit_code, ExitCode.FINDINGS_PRESENT)
        self.assertIn("REPAIR 1 OF 2", output)
        self.assertRegex(output, r"1  a\.py +4 +CWE-78 +OS command injection +yes")
        self.assertRegex(output, r"HUMAN APPROVAL +\[SKIP\] +skipped")
        self.assertIn("REPAIR 2 OF 2", output)
        self.assertRegex(output, r"1  b\.py +4 +CWE-78 +OS command injection +yes")
        self.assertRegex(output, r"WRITE +\[PASS\] +b\.py replaced atomically")
        self.assertIn("repaired 1   skipped 1", output)
        self.assertIn("1 finding still in the project", output)

    def test_every_approved_finding_is_repaired_even_in_one_file(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            target.write_text(TWO_IN_ONE_FILE, encoding="utf-8")
            answers = _Answers("approve", "approve")

            exit_code, output, runner = _walk(root, answers)

            written = target.read_text(encoding="utf-8")
        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertEqual(answers.asked, 2)
        self.assertNotIn("os.system(command)", written)
        self.assertIn("REPAIR 2 OF 2", output)
        self.assertIn("repaired 2   skipped 0", output)
        self.assertNotIn("No project file was modified.", output)
        # Each repair ran its own baseline, patched, pre-write and final tests.
        self.assertEqual(runner.phases.count(FunctionalTestPhase.FINAL), 2)

    def test_a_phrase_that_does_not_match_is_not_a_write(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            target.write_text(VULNERABLE, encoding="utf-8")

            exit_code, output, runner = _walk(root, _Answers("APPLY"))

            self.assertEqual(target.read_text(encoding="utf-8"), VULNERABLE)
        self.assertEqual(exit_code, ExitCode.FINDINGS_PRESENT)
        self.assertRegex(output, r"HUMAN APPROVAL +\[SKIP\] +the phrase did not match")
        self.assertIn("No project file was modified.", output)
        self.assertNotIn(FunctionalTestPhase.FINAL, runner.phases)


if __name__ == "__main__":
    unittest.main()
