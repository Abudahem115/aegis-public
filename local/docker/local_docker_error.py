"""Typed failure for the shared local Docker daemon boundary."""

from core_engine.exceptions import AEGisBaseException


class LocalDockerError(AEGisBaseException):
    """Raised when Docker routing is unavailable, remote, or malformed."""
