"""Typed failure raised at the local project-configuration boundary."""

from core_engine.exceptions import AEGisBaseException


class ProjectConfigurationError(AEGisBaseException):
    """Reject malformed, unsafe, incompatible, or conflicting configuration."""
