"""Fail-closed validation for Python resource-lifetime contexts."""

from .python_resource_lifetime_context import python_resource_lifetime_context
from .resource_lifetime_context import ResourceLifetimeContext


def resource_lifetime_context_contract_error(context: object) -> str | None:
    """Reject anything that is not the canonical Python lifetime context."""

    if not isinstance(context, ResourceLifetimeContext):
        return f"Expected ResourceLifetimeContext, got {type(context).__name__}."
    if context != python_resource_lifetime_context():
        return "ResourceLifetimeContext must equal the canonical Python profile."
    return None
