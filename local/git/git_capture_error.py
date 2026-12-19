"""Typed failure raised at the local Git change-capture boundary."""

from core_engine.exceptions import AEGisBaseException


class GitCaptureError(AEGisBaseException):
    """Raised when working-tree changes cannot be safely determined."""
