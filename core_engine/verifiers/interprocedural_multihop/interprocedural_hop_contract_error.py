"""Contract error checker for InterproceduralHop."""

from ...parsers import SourceSpan
from .interprocedural_direction import InterproceduralDirection
from .interprocedural_hop import InterproceduralHop
from .interprocedural_hop_id import interprocedural_hop_id


def interprocedural_hop_contract_error(
    hop: InterproceduralHop,
) -> str | None:
    """Validate InterproceduralHop invariants."""

    if not isinstance(hop.hop_id, str) or len(hop.hop_id) != 64:
        return "InterproceduralHop.hop_id must be a 64-character SHA-256 hex string."
    if not isinstance(hop.from_module_id, str) or not hop.from_module_id:
        return "InterproceduralHop.from_module_id must be a non-empty string."
    if not isinstance(hop.from_definition_id, str) or not hop.from_definition_id:
        return "InterproceduralHop.from_definition_id must be a non-empty string."
    if not isinstance(hop.to_module_id, str) or not hop.to_module_id:
        return "InterproceduralHop.to_module_id must be a non-empty string."
    if not isinstance(hop.to_definition_id, str) or not hop.to_definition_id:
        return "InterproceduralHop.to_definition_id must be a non-empty string."
    if not isinstance(hop.direction, InterproceduralDirection):
        return (
            "InterproceduralHop.direction must be an InterproceduralDirection member."
        )
    if not isinstance(hop.call_site_span, SourceSpan):
        return "InterproceduralHop.call_site_span must be a SourceSpan."
    if hop.call_site_span.start_byte > hop.call_site_span.end_byte:
        return "InterproceduralHop.call_site_span start_byte cannot exceed end_byte."

    expected_id = interprocedural_hop_id(
        hop.from_module_id,
        hop.from_definition_id,
        hop.to_module_id,
        hop.to_definition_id,
        hop.direction,
        hop.call_site_span,
    )
    if hop.hop_id != expected_id:
        return (
            f"InterproceduralHop.hop_id digest mismatch: "
            f"expected '{expected_id}', got '{hop.hop_id}'."
        )

    return None
