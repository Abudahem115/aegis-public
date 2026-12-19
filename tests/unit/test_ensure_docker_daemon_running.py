"""A repair starts Docker Desktop when it is off, and says so plainly when it cannot."""

import subprocess
import tempfile
import unittest
from collections.abc import Callable
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from local.cli.build_argument_parser import build_argument_parser
from local.cli.exit_code import ExitCode
from local.cli.run_scan_fix import run_scan_fix
from local.docker.docker_daemon_start_result import DockerDaemonStartResult
from local.docker.docker_daemon_state import DockerDaemonState
from local.docker.ensure_docker_daemon_running import ensure_docker_daemon_running
from local.patching.create_functional_test_result import (
    create_functional_test_result,
)
from local.patching.functional_test_phase import FunctionalTestPhase
from local.patching.functional_test_result import FunctionalTestResult
from local.patching.functional_test_status import FunctionalTestStatus

VULNERABLE = "import os\ndef run():\n    command = input()\n    os.system(command)\n"
LOCAL_ENDPOINT = '"npipe:////./pipe/dockerDesktopLinuxEngine"'


class _Docker:
    """A docker CLI whose daemon answers after a number of version probes."""

    def __init__(
        self,
        ready_after: int | None,
        endpoint: str = LOCAL_ENDPOINT,
        desktop_start: bool = False,
    ) -> None:
        self.ready_after = ready_after
        self.endpoint = endpoint
        self.desktop_start = desktop_start
        self.desktop_starts = 0
        self.probes = 0

    def __call__(
        self, command: list[str], **_options: object
    ) -> subprocess.CompletedProcess[str]:
        if command[1] == "context":
            return subprocess.CompletedProcess(command, 0, self.endpoint, "")
        if command[1] == "desktop":
            self.desktop_starts += 1
            if self.desktop_start:
                return subprocess.CompletedProcess(command, 0, "", "")
            return subprocess.CompletedProcess(
                command, 1, "", "docker: 'desktop' is not a docker command."
            )
        self.probes += 1
        if self.ready_after is not None and self.probes > self.ready_after:
            return subprocess.CompletedProcess(command, 0, "28.3.2\n", "")
        return subprocess.CompletedProcess(
            command, 1, "", "failed to connect to the docker API"
        )


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    def monotonic(self) -> float:
        return self.now


class _Launcher:
    def __init__(self, error: OSError | None = None) -> None:
        self.error = error
        self.commands: list[list[str]] = []

    def __call__(self, command: list[str], **_options: object) -> object:
        self.commands.append(command)
        if self.error is not None:
            raise self.error
        return object()


def _ensure(
    docker: _Docker,
    launcher: _Launcher,
    platform: str = "win32",
    program_files: str = r"C:\Program Files",
) -> tuple[DockerDaemonStartResult, list[str]]:
    clock = _Clock()
    reports: list[str] = []
    result = ensure_docker_daemon_running(
        reports.append,
        process_runner=docker,
        launcher=launcher,
        platform=platform,
        process_environment={"ProgramFiles": program_files},
        sleep=clock.sleep,
        monotonic=clock.monotonic,
        start_timeout_seconds=60,
    )
    return result, reports


class EnsureDockerDaemonRunningTests(unittest.TestCase):
    def test_a_running_daemon_starts_nothing(self) -> None:
        launcher = _Launcher()

        result, reports = _ensure(_Docker(ready_after=0), launcher)

        self.assertIs(result.state, DockerDaemonState.ALREADY_RUNNING)
        self.assertEqual(launcher.commands, [])
        self.assertEqual(reports, [])

    def test_a_stopped_daemon_is_started_and_waited_for(self) -> None:
        with tempfile.TemporaryDirectory() as program_files:
            executable = Path(program_files, "Docker", "Docker", "Docker Desktop.exe")
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"")
            launcher = _Launcher()

            result, reports = _ensure(
                _Docker(ready_after=8), launcher, program_files=program_files
            )

        self.assertIs(result.state, DockerDaemonState.STARTED)
        self.assertEqual(launcher.commands, [[str(executable)]])
        self.assertIn("starting Docker Desktop", reports[0])
        self.assertTrue(any("waiting for Docker Desktop" in r for r in reports))

    def test_docker_desktop_start_is_used_before_launching_the_application(
        self,
    ) -> None:
        docker = _Docker(ready_after=4, desktop_start=True)
        launcher = _Launcher()

        result, _reports = _ensure(docker, launcher)

        self.assertIs(result.state, DockerDaemonState.STARTED)
        self.assertEqual(docker.desktop_starts, 1)
        self.assertEqual(launcher.commands, [])

    def test_a_daemon_that_never_answers_stops_at_the_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as program_files:
            executable = Path(program_files, "Docker", "Docker", "Docker Desktop.exe")
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"")

            result, _reports = _ensure(
                _Docker(ready_after=None), _Launcher(), program_files=program_files
            )

        self.assertIs(result.state, DockerDaemonState.NOT_RUNNING)
        self.assertIn("did not become ready within 60 seconds", result.detail)

    def test_a_missing_docker_desktop_is_named(self) -> None:
        with tempfile.TemporaryDirectory() as program_files:
            launcher = _Launcher()

            result, _reports = _ensure(
                _Docker(ready_after=None), launcher, program_files=program_files
            )

        self.assertIs(result.state, DockerDaemonState.NOT_RUNNING)
        self.assertIn("Docker Desktop was not found", result.detail)
        self.assertEqual(launcher.commands, [])

    def test_a_launch_error_is_named(self) -> None:
        with tempfile.TemporaryDirectory() as program_files:
            executable = Path(program_files, "Docker", "Docker", "Docker Desktop.exe")
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"")

            result, _reports = _ensure(
                _Docker(ready_after=None),
                _Launcher(PermissionError()),
                program_files=program_files,
            )

        self.assertIs(result.state, DockerDaemonState.NOT_RUNNING)
        self.assertIn("could not be started: PermissionError", result.detail)

    def test_linux_gets_the_command_instead_of_a_launch(self) -> None:
        launcher = _Launcher()

        result, _reports = _ensure(_Docker(ready_after=None), launcher, "linux")

        self.assertIs(result.state, DockerDaemonState.NOT_RUNNING)
        self.assertIn("systemctl start docker", result.detail)
        self.assertEqual(launcher.commands, [])

    def test_a_remote_docker_context_is_refused_before_any_launch(self) -> None:
        launcher = _Launcher()

        result, _reports = _ensure(
            _Docker(ready_after=0, endpoint='"tcp://10.0.0.5:2375"'), launcher
        )

        self.assertIs(result.state, DockerDaemonState.NOT_RUNNING)
        self.assertIn("local Docker socket", result.detail)
        self.assertEqual(launcher.commands, [])

    def test_a_missing_docker_command_is_named(self) -> None:
        def no_docker(
            _command: list[str], **_options: object
        ) -> subprocess.CompletedProcess[str]:
            raise FileNotFoundError

        clock = _Clock()
        result = ensure_docker_daemon_running(
            lambda _message: None,
            process_runner=no_docker,
            launcher=_Launcher(),
            platform="win32",
            process_environment={},
            sleep=clock.sleep,
            monotonic=clock.monotonic,
        )

        self.assertIs(result.state, DockerDaemonState.NOT_RUNNING)
        self.assertIn("docker command was not found", result.detail)


class InteractiveStringIO(StringIO):
    def isatty(self) -> bool:
        return True


def _passing_runner(
    phase: FunctionalTestPhase, *_arguments: object
) -> FunctionalTestResult:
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


def _never(_message: str) -> str:
    raise AssertionError("the approval prompt must not be shown")


def _wrong_phrase(_message: str) -> str:
    return "not the phrase"


class RepairWalkStartsDockerTests(unittest.TestCase):
    def _walk(
        self,
        starter_result: DockerDaemonStartResult,
        prompt: Callable[[str], str] = _never,
    ) -> tuple[int, str, str]:
        def starter(report: Callable[[str], None]) -> DockerDaemonStartResult:
            if starter_result.state is not DockerDaemonState.ALREADY_RUNNING:
                report("Docker is not running; starting Docker Desktop")
            return starter_result

        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "app.py")
            target.write_text(VULNERABLE, encoding="utf-8")
            stdout = InteractiveStringIO()
            arguments = build_argument_parser().parse_args(
                ["--color", "never", "scan", root, "--fix"]
            )

            with patch("sys.stdin", InteractiveStringIO()), redirect_stdout(stdout):
                exit_code = run_scan_fix(
                    arguments, _passing_runner, prompt, docker_starter=starter
                )

            return exit_code, stdout.getvalue(), target.read_text(encoding="utf-8")

    def test_docker_that_cannot_start_stops_the_walk_before_the_tests(self) -> None:
        exit_code, output, source = self._walk(
            DockerDaemonStartResult(
                DockerDaemonState.NOT_RUNNING,
                "Docker Desktop did not become ready within 180 seconds.",
            )
        )

        self.assertEqual(exit_code, ExitCode.FINDINGS_PRESENT)
        self.assertEqual(source, VULNERABLE)
        self.assertRegex(output, r"FUNCTIONAL TESTS +\[STOP\] +Docker is not running")
        self.assertIn("did not become ready within 180 seconds", output)
        self.assertIn("Start Docker Desktop", output)
        self.assertNotIn("[RUN]     unittests", output)
        self.assertNotIn("do not pass", output)

    def test_docker_started_by_the_walk_is_announced_and_the_tests_run(self) -> None:
        exit_code, output, source = self._walk(
            DockerDaemonStartResult(DockerDaemonState.STARTED),
            _wrong_phrase,
        )

        self.assertEqual(exit_code, ExitCode.FINDINGS_PRESENT)
        self.assertEqual(source, VULNERABLE)
        self.assertIn("starting Docker Desktop", output)
        self.assertRegex(output, r"FUNCTIONAL TESTS +\[PASS\] +Docker Desktop started")
        self.assertRegex(output, r"FUNCTIONAL TESTS +\[PASS\] +baseline passed")


if __name__ == "__main__":
    unittest.main()
