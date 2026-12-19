"""Whether the local Docker daemon was ready for a repair's tests."""

from enum import StrEnum


class DockerDaemonState(StrEnum):
    """Separate a daemon that was up, one AEGis started, and one still down."""

    ALREADY_RUNNING = "already_running"
    STARTED = "started"
    NOT_RUNNING = "not_running"
