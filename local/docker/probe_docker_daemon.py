"""Ask the Docker CLI whether its local daemon answers."""

import subprocess  # nosec B404
from collections.abc import Callable, Mapping

from .constants import DOCKER_DAEMON_PROBE_TIMEOUT_SECONDS


def probe_docker_daemon(
    docker_executable: str,
    process_runner: Callable[..., subprocess.CompletedProcess[str]],
    process_environment: Mapping[str, str],
) -> bool:
    """Return True only when the daemon reports a server version.

    OSError is left to the caller: a missing docker command is a different
    problem from a stopped daemon, and starting Docker Desktop cannot fix it.
    """

    try:
        completed = process_runner(
            [docker_executable, "version", "--format", "{{.Server.Version}}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=DOCKER_DAEMON_PROBE_TIMEOUT_SECONDS,
            check=False,
            env=dict(process_environment),
        )
    except subprocess.TimeoutExpired:
        return False
    return completed.returncode == 0 and bool(completed.stdout.strip())
