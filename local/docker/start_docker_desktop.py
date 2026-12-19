"""Ask Docker Desktop to start its engine."""

import subprocess  # nosec B404
from collections.abc import Callable, Mapping
from pathlib import Path

from .constants import DOCKER_DAEMON_PROBE_TIMEOUT_SECONDS


def start_docker_desktop(
    platform: str,
    process_environment: Mapping[str, str],
    launcher: Callable[..., object],
    docker_executable: str,
    process_runner: Callable[..., subprocess.CompletedProcess[str]],
) -> str:
    """Start Docker Desktop and return "", or return why it could not be started.

    `docker desktop start` comes first: it also starts an engine that was
    stopped while the Docker Desktop window stayed open, which launching the
    application again does not. Older installations without that command fall
    back to launching the application from its standard install location, never
    a program found on PATH. Nothing is launched where the daemon is a system
    service.
    """

    try:
        started = process_runner(
            [docker_executable, "desktop", "start", "--detach"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=DOCKER_DAEMON_PROBE_TIMEOUT_SECONDS,
            check=False,
            env=dict(process_environment),
        )
        if started.returncode == 0:
            return ""
    except (OSError, subprocess.TimeoutExpired):
        pass

    if platform == "win32":
        program_files = process_environment.get("ProgramFiles", r"C:\Program Files")
        executable = Path(program_files, "Docker", "Docker", "Docker Desktop.exe")
        if not executable.is_file():
            return f"Docker Desktop was not found at {executable}."
        command = [str(executable)]
        # The Windows flags, spelled out so the module also type-checks elsewhere:
        # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP, so Docker Desktop outlives
        # the scan and ignores its Ctrl+C.
        creation_flags = 0x00000008 | 0x00000200
    elif platform == "darwin":
        command = ["/usr/bin/open", "-a", "Docker"]
        creation_flags = 0
    else:
        return "Start the Docker daemon, for example: sudo systemctl start docker"
    try:
        launcher(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            creationflags=creation_flags,
        )
    except OSError as error:
        return f"Docker Desktop could not be started: {type(error).__name__}."
    return ""
