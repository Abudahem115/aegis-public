"""Contract error checker for LiteralValueLocation."""

from ...parsers import SourceSpan
from .literal_location_completeness import LiteralLocationCompleteness
from .literal_location_uncertainty_reason import LiteralLocationUncertaintyReason
from .literal_value_location import LiteralValueLocation
from .literal_value_location_id import literal_value_location_id
from .location_access_kind import LocationAccessKind
from .location_kind import LocationKind


def literal_value_location_contract_error(
    location: LiteralValueLocation,
    expected_module_id: str,
    expected_source_sha256: str,
) -> str | None:
    """Validate one LiteralValueLocation against contract invariants."""

    if not isinstance(location.location_id, str) or len(location.location_id) != 64:
        return "LiteralValueLocation.location_id must be a 64-character SHA-256 hex string."
    if (
        not isinstance(location.module_id, str)
        or location.module_id != expected_module_id
    ):
        return f"LiteralValueLocation.module_id must match expected module '{expected_module_id}'."
    if (
        not isinstance(location.source_sha256, str)
        or location.source_sha256 != expected_source_sha256
    ):
        return f"LiteralValueLocation.source_sha256 must match expected SHA-256 '{expected_source_sha256}'."
    if not isinstance(location.definition_id, str) or not location.definition_id:
        return "LiteralValueLocation.definition_id must be a non-empty string."
    if not isinstance(location.base_name, str) or not location.base_name:
        return "LiteralValueLocation.base_name must be a non-empty string."
    if not isinstance(location.kind, LocationKind):
        return "LiteralValueLocation.kind must be a LocationKind member."
    if not isinstance(location.access_kind, LocationAccessKind):
        return "LiteralValueLocation.access_kind must be a LocationAccessKind member."

    if location.kind is LocationKind.ATTRIBUTE:
        if not isinstance(location.attribute_name, str) or not location.attribute_name:
            return "LiteralValueLocation of kind ATTRIBUTE must specify non-empty attribute_name."
        if location.literal_key is not None:
            return "LiteralValueLocation of kind ATTRIBUTE cannot specify literal_key."
    elif location.kind is LocationKind.SUBSCRIPT:
        if location.literal_key is not None and not isinstance(
            location.literal_key, str
        ):
            return "LiteralValueLocation literal_key must be a string if specified."
        if location.attribute_name is not None:
            return (
                "LiteralValueLocation of kind SUBSCRIPT cannot specify attribute_name."
            )

    if not isinstance(location.span, SourceSpan):
        return "LiteralValueLocation.span must be a SourceSpan."
    if location.span.start_byte > location.span.end_byte:
        return "LiteralValueLocation.span start_byte cannot exceed end_byte."

    if location.value_expression_span is not None:
        if not isinstance(location.value_expression_span, SourceSpan):
            return "LiteralValueLocation.value_expression_span must be a SourceSpan."
        if (
            location.value_expression_span.start_byte
            > location.value_expression_span.end_byte
        ):
            return "LiteralValueLocation.value_expression_span start_byte cannot exceed end_byte."

    if not isinstance(location.completeness, LiteralLocationCompleteness):
        return "LiteralValueLocation.completeness must be a LiteralLocationCompleteness member."
    if not isinstance(location.uncertainty_reasons, tuple):
        return "LiteralValueLocation.uncertainty_reasons must be a tuple."
    for r in location.uncertainty_reasons:
        if not isinstance(r, LiteralLocationUncertaintyReason):
            return f"LiteralValueLocation contains invalid uncertainty reason: {r!r}."

    expected_id = literal_value_location_id(
        location.module_id,
        location.definition_id,
        location.source_sha256,
        location.base_name,
        location.kind,
        location.access_kind,
        location.attribute_name,
        location.literal_key,
        location.literal_key_type,
        location.span,
        location.value_expression_span,
    )
    if location.location_id != expected_id:
        return (
            f"LiteralValueLocation.location_id digest mismatch: "
            f"expected '{expected_id}', got '{location.location_id}'."
        )

    return None
