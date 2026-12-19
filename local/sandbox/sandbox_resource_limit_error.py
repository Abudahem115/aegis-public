"""Typed resource-limit failure for the local sandbox boundary."""

from .sandbox_execution_error import SandboxExecutionError


class SandboxResourceLimitError(SandboxExecutionError):
    """Raised when a container exceeds an explicit time or memory ceiling."""
