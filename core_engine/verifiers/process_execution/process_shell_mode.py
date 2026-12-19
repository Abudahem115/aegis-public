"""Statically established subprocess shell selection."""

from enum import StrEnum


class ProcessShellMode(StrEnum):
    """Whether Python inserts a platform shell for the invocation."""

    DISABLED = "disabled"
    ENABLED = "enabled"
    UNKNOWN = "unknown"
