"""Immutable semantic boundary for one dynamic Python construct."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .dynamic_boundary_completeness import DynamicBoundaryCompleteness
from .dynamic_boundary_kind import DynamicBoundaryKind
from .dynamic_boundary_reason import DynamicBoundaryReason


@dataclass(frozen=True, slots=True)
class DynamicSemanticBoundary:
    """Explicit semantic anchor and boundary for a dynamic reflection or execution construct."""

    boundary_id: str
    module_id: str
    definition_id: str
    source_sha256: str
    kind: DynamicBoundaryKind
    span: SourceSpan
    target_expression: str | None
    completeness: DynamicBoundaryCompleteness
    reason: DynamicBoundaryReason
