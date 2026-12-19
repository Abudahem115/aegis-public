"""Explicit execution-isolation modes supported by the local scan command."""

from enum import StrEnum


class IsolationMode(StrEnum):
    """Select one visible worker boundary without silent fallback."""

    PROCESS = "process"
    CONTAINER = "container"
