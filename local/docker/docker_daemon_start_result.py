"""Outcome of making sure the local Docker daemon is running."""

from dataclasses import dataclass

from .docker_daemon_state import DockerDaemonState


@dataclass(frozen=True, slots=True)
class DockerDaemonStartResult:
    """The daemon state and, when it is not running, what the operator can do."""

    state: DockerDaemonState
    detail: str = ""
