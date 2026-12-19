"""Start Docker Desktop for a repair's tests when the daemon is not running."""

import subprocess  # nosec B404
import sys
import time
from collections.abc import Callable, Mapping

from .constants import (
    DOCKER_DAEMON_POLL_INTERVAL_SECONDS,
    DOCKER_DESKTOP_PROGRESS_INTERVAL_SECONDS,
    DOCKER_DESKTOP_START_TIMEOUT_SECONDS,
)
from .create_local_docker_environment import create_local_docker_environment
from .docker_daemon_start_result import DockerDaemonStartResult
from .docker_daemon_state import DockerDaemonState
from .local_docker_error import LocalDockerError
from .probe_docker_daemon import probe_docker_daemon
from .start_docker_desktop import start_docker_desktop
from .validate_local_docker_endpoint import validate_local_docker_endpoint

_NO_DOCKER = "The docker command was not found. Install Docker Desktop."


def ensure_docker_daemon_running(
    report: Callable[[str], None],
    *,
    docker_executable: str = "docker",
    process_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    launcher: Callable[..., object] = subprocess.Popen,
    platform: str = sys.platform,
    process_environment: Mapping[str, str] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
    start_timeout_seconds: float = DOCKER_DESKTOP_START_TIMEOUT_SECONDS,
) -> DockerDaemonStartResult:
    """Return whether the local daemon is up, starting Docker Desktop if needed.

    It is called only after a person has asked for a repair, so launching the
    application is what they asked for. The endpoint must still be local: a
    remote Docker context is refused before anything is started, as the test
    runner itself would refuse it. The wait is bounded, and each step is
    reported so a slow start never looks like a hang.
    """

    environment = (
        create_local_docker_environment()
        if process_environment is None
        else dict(process_environment)
    )
    try:
        validate_local_docker_endpoint(docker_executable, process_runner, environment)
        if probe_docker_daemon(docker_executable, process_runner, environment):
            return DockerDaemonStartResult(DockerDaemonState.ALREADY_RUNNING)
    except LocalDockerError as error:
        if error.details == FileNotFoundError.__name__:
            return DockerDaemonStartResult(DockerDaemonState.NOT_RUNNING, _NO_DOCKER)
        return DockerDaemonStartResult(DockerDaemonState.NOT_RUNNING, error.message)
    except OSError:
        return DockerDaemonStartResult(DockerDaemonState.NOT_RUNNING, _NO_DOCKER)

    report("Docker is not running; starting Docker Desktop")
    launch_problem = start_docker_desktop(
        platform, environment, launcher, docker_executable, process_runner
    )
    if launch_problem:
        return DockerDaemonStartResult(DockerDaemonState.NOT_RUNNING, launch_problem)

    started_at = monotonic()
    next_report = DOCKER_DESKTOP_PROGRESS_INTERVAL_SECONDS
    while True:
        sleep(DOCKER_DAEMON_POLL_INTERVAL_SECONDS)
        try:
            if probe_docker_daemon(docker_executable, process_runner, environment):
                return DockerDaemonStartResult(DockerDaemonState.STARTED)
        except OSError:
            return DockerDaemonStartResult(DockerDaemonState.NOT_RUNNING, _NO_DOCKER)
        waited = monotonic() - started_at
        if waited >= start_timeout_seconds:
            return DockerDaemonStartResult(
                DockerDaemonState.NOT_RUNNING,
                f"Docker Desktop did not become ready within "
                f"{int(start_timeout_seconds)} seconds.",
            )
        if waited >= next_report:
            report(f"waiting for Docker Desktop to start, {int(waited)} s")
            next_report += DOCKER_DESKTOP_PROGRESS_INTERVAL_SECONDS
