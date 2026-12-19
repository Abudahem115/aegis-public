"""Distinct roles controlled by tracked input at a process boundary."""

from enum import StrEnum


class ProcessControlKind(StrEnum):
    """Do not collapse shell, executable, and argument control."""

    SHELL_COMMAND = "shell_command"
    EXECUTABLE_SELECTION = "executable_selection"
    ARGUMENT = "argument"
    UNKNOWN = "unknown"
