"""Immutable semantic boundary for one exception-sensitive construct."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .exception_boundary_completeness import ExceptionBoundaryCompleteness
from .exception_construct_kind import ExceptionConstructKind
from .exception_semantic_reason import ExceptionSemanticReason


@dataclass(frozen=True, slots=True)
class ExceptionSemanticBoundary:
    """Explicit semantic anchor and control-flow boundary for an exception construct."""

    boundary_id: str
    module_id: str
    definition_id: str
    source_sha256: str
    construct_kind: ExceptionConstructKind
    span: SourceSpan
    owning_try_boundary_id: str | None
    affects_control_flow: bool
    completeness: ExceptionBoundaryCompleteness
    reason: ExceptionSemanticReason
