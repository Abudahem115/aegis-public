"""Explicit target-platform profiles for process execution."""

from enum import StrEnum


class ProcessPlatformProfile(StrEnum):
    """Reviewed platform semantics selected independently of the scanner host."""

    POSIX = "posix"
    WINDOWS = "windows"
