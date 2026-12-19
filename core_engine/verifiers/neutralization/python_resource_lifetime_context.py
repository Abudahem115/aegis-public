"""Canonical Python resource-lifetime context constructor."""

from ...parsers import LanguageId
from .constants import RESOURCE_LIFETIME_CONTEXT_SCHEMA_VERSION
from .resource_lifetime_context import ResourceLifetimeContext


def python_resource_lifetime_context() -> ResourceLifetimeContext:
    """Return the pinned Python function-local release context."""

    return ResourceLifetimeContext(
        context_schema_version=RESOURCE_LIFETIME_CONTEXT_SCHEMA_VERSION,
        context_id="aegis.python.resource.function-local-release",
        context_version="1.0.0",
        language_id=LanguageId.PYTHON,
        release_profile="released-somewhere-in-the-acquiring-function",
    )
