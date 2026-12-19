"""Typed failure for the local execution-isolation boundary."""

from core_engine.exceptions import AEGisBaseException


class SandboxExecutionError(AEGisBaseException):
    """Raised when an isolated worker cannot produce trusted complete output."""
