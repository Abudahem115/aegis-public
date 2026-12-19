"""Call-edge resolution states."""

from enum import StrEnum


class CallResolutionStatus(StrEnum):
    """Whether the minimal linker found one project definition target."""

    RESOLVED = "resolved"
    UNRESOLVED = "unresolved"
