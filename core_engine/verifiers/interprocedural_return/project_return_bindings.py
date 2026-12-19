"""Immutable project-wide return bindings result."""

from dataclasses import dataclass

from .return_binding import ReturnBinding
from .return_binding_completeness import ReturnBindingCompleteness
from .return_binding_uncertainty import ReturnBindingUncertainty


@dataclass(frozen=True)
class ProjectReturnBindings:
    """Canonical collection of return bindings for an entire project."""

    schema_version: str
    bindings_id: str
    call_graph_digest: str
    bindings: tuple[ReturnBinding, ...]
    uncertainties: tuple[ReturnBindingUncertainty, ...]
    completeness: ReturnBindingCompleteness
