"""Fail-closed validation for Python variable-binding contexts."""

from .python_variable_binding_context import python_variable_binding_context
from .variable_binding_context import VariableBindingContext


def variable_binding_context_contract_error(context: object) -> str | None:
    """Reject anything that is not the canonical Python binding context."""

    if not isinstance(context, VariableBindingContext):
        return f"Expected VariableBindingContext, got {type(context).__name__}."
    if context != python_variable_binding_context():
        return "VariableBindingContext must equal the canonical Python profile."
    return None
