"""Canonical Python variable-binding context constructor."""

from ...parsers import LanguageId
from .constants import VARIABLE_BINDING_CONTEXT_SCHEMA_VERSION
from .variable_binding_context import VariableBindingContext


def python_variable_binding_context() -> VariableBindingContext:
    """Return the pinned Python bound-on-every-path context."""

    return VariableBindingContext(
        context_schema_version=VARIABLE_BINDING_CONTEXT_SCHEMA_VERSION,
        context_id="aegis.python.variable.bound-on-every-modeled-path",
        context_version="1.0.0",
        language_id=LanguageId.PYTHON,
        binding_profile="bound-on-every-path-of-the-modeled-control-flow-graph",
    )
