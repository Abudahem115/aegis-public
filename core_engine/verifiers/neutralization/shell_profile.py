"""Explicit command-shell profiles for neutralization semantics."""

from enum import StrEnum


class ShellProfile(StrEnum):
    """Reviewed shell semantics selected independently of the scanner host."""

    POSIX_SH = "posix_sh"
    WINDOWS_CMD = "windows_cmd"
