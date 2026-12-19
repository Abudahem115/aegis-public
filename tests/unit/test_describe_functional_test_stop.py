"""A repair walk names why the tests stopped: no Docker, no tests, or failing tests."""

import argparse
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from local.cli.build_argument_parser import build_argument_parser
from local.cli.describe_functional_test_stop import describe_functional_test_stop
from local.cli.exit_code import ExitCode
from local.cli.run_scan_fix import run_scan_fix
from local.patching.create_functional_test_result import (
    create_functional_test_result,
)
from local.patching.functional_test_phase import FunctionalTestPhase
from local.patching.functional_test_result import FunctionalTestResult
from local.patching.functional_test_status import FunctionalTestStatus

VULNERABLE = "import os\ndef run():\n    command = input()\n    os.system(command)\n"
DAEMON_DOWN = (
    "Docker could not inspect the image: failed to connect to the docker API "
    "at npipe:////./pipe/dockerDesktopLinuxEngine; check if the path is correct "
    "and if the daemon is running"
)
NO_TESTS = "No Python unittest was discovered; patch application is blocked."


class InteractiveStringIO(StringIO):
    def isatty(self) -> bool:
        return True


def _result(
    status: FunctionalTestStatus,
    detail: str,
    phase: FunctionalTestPhase = FunctionalTestPhase.BASELINE,
) -> FunctionalTestResult:
    ran = status in (FunctionalTestStatus.PASSED, FunctionalTestStatus.FAILED)
    return create_functional_test_result(
        phase,
        status,
        "python:3.12-slim",
        f"sha256:{'a' * 64}",
        (1 if status is FunctionalTestStatus.FAILED else 0) if ran else None,
        ran,
        0.01,
        detail,
    )


def _never(_message: str) -> str:
    raise AssertionError("the approval prompt must not be shown")


def _fix_arguments(project: str) -> argparse.Namespace:
    return build_argument_parser().parse_args(
        ["--color", "never", "scan", project, "--fix"]
    )


class DescribeFunctionalTestStopTests(unittest.TestCase):
    def test_a_stopped_docker_daemon_is_named_with_what_to_do(self) -> None:
        reason = describe_functional_test_stop(
            _result(FunctionalTestStatus.ERROR, DAEMON_DOWN), True
        )

        self.assertIn("Docker is not running", reason)
        self.assertIn("Start Docker Desktop", reason)
        self.assertNotIn("do not pass", reason)

    def test_other_docker_errors_are_not_called_failing_tests(self) -> None:
        reason = describe_functional_test_stop(
            _result(FunctionalTestStatus.ERROR, "Docker test execution timed out."),
            True,
        )

        self.assertIn("Docker could not run the project's tests", reason)
        self.assertNotIn("do not pass", reason)

    def test_a_project_without_tests_is_named(self) -> None:
        reason = describe_functional_test_stop(
            _result(FunctionalTestStatus.NOT_RUN, NO_TESTS), True
        )

        self.assertIn("no unittest tests", reason)
        self.assertNotIn("do not pass", reason)

    def test_failing_tests_keep_their_own_reasons(self) -> None:
        baseline = describe_functional_test_stop(
            _result(FunctionalTestStatus.FAILED, "FAILED (failures=1)"), True
        )
        patched = describe_functional_test_stop(
            _result(
                FunctionalTestStatus.FAILED,
                "FAILED (failures=1)",
                FunctionalTestPhase.PATCHED,
            ),
            False,
        )

        self.assertIn("do not pass before the repair", baseline)
        self.assertIn("do not pass with it", patched)

    def test_the_walk_tells_the_operator_to_start_docker(self) -> None:
        def docker_down(
            phase: FunctionalTestPhase, *_arguments: object
        ) -> FunctionalTestResult:
            return _result(FunctionalTestStatus.ERROR, DAEMON_DOWN, phase)

        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            target.write_text(VULNERABLE, encoding="utf-8")
            stdout = InteractiveStringIO()

            with patch("sys.stdin", InteractiveStringIO()), redirect_stdout(stdout):
                exit_code = run_scan_fix(_fix_arguments(root), docker_down, _never)

            self.assertEqual(target.read_text(encoding="utf-8"), VULNERABLE)
        self.assertEqual(exit_code, ExitCode.FINDINGS_PRESENT)
        self.assertIn("Docker is not running", stdout.getvalue())
        self.assertNotIn("do not pass", stdout.getvalue())
        self.assertIn("No project file was modified.", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
