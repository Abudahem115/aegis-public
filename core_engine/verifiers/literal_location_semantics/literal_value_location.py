"""Immutable representation of a literal attribute or subscript location."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .literal_location_completeness import LiteralLocationCompleteness
from .literal_location_uncertainty_reason import LiteralLocationUncertaintyReason
from .location_access_kind import LocationAccessKind
from .location_kind import LocationKind


@dataclass(frozen=True, slots=True)
class LiteralValueLocation:
    """Explicit semantic fact for an attribute or subscript access."""

    location_id: str
    module_id: str
    definition_id: str
    source_sha256: str
    base_name: str
    kind: LocationKind
    access_kind: LocationAccessKind
    attribute_name: str | None
    literal_key: str | None
    literal_key_type: str | None
    span: SourceSpan
    value_expression_span: SourceSpan | None
    completeness: LiteralLocationCompleteness
    uncertainty_reasons: tuple[LiteralLocationUncertaintyReason, ...]
