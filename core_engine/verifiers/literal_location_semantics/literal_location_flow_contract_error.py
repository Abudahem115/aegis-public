"""Contract error checker for LiteralLocationFlow."""

from .literal_location_flow import LiteralLocationFlow
from .literal_location_flow_id import literal_location_flow_id
from .location_kind import LocationKind


def literal_location_flow_contract_error(
    flow: LiteralLocationFlow,
    expected_module_id: str,
    expected_source_sha256: str,
) -> str | None:
    """Validate one LiteralLocationFlow against contract invariants."""

    if not isinstance(flow.flow_id, str) or len(flow.flow_id) != 64:
        return "LiteralLocationFlow.flow_id must be a 64-character SHA-256 hex string."
    if not isinstance(flow.module_id, str) or flow.module_id != expected_module_id:
        return f"LiteralLocationFlow.module_id must match expected module '{expected_module_id}'."
    if (
        not isinstance(flow.source_sha256, str)
        or flow.source_sha256 != expected_source_sha256
    ):
        return f"LiteralLocationFlow.source_sha256 must match expected SHA-256 '{expected_source_sha256}'."
    if not isinstance(flow.definition_id, str) or not flow.definition_id:
        return "LiteralLocationFlow.definition_id must be a non-empty string."
    if not isinstance(flow.write_location_id, str) or len(flow.write_location_id) != 64:
        return "LiteralLocationFlow.write_location_id must be a 64-character SHA-256 hex string."
    if not isinstance(flow.read_location_id, str) or len(flow.read_location_id) != 64:
        return "LiteralLocationFlow.read_location_id must be a 64-character SHA-256 hex string."
    if not isinstance(flow.base_name, str) or not flow.base_name:
        return "LiteralLocationFlow.base_name must be a non-empty string."
    if not isinstance(flow.kind, LocationKind):
        return "LiteralLocationFlow.kind must be a LocationKind member."

    if flow.kind is LocationKind.ATTRIBUTE:
        if not isinstance(flow.attribute_name, str) or not flow.attribute_name:
            return "LiteralLocationFlow of kind ATTRIBUTE must specify attribute_name."
        if flow.literal_key is not None:
            return "LiteralLocationFlow of kind ATTRIBUTE cannot specify literal_key."
    elif flow.kind is LocationKind.SUBSCRIPT:
        if flow.literal_key is not None and not isinstance(flow.literal_key, str):
            return "LiteralLocationFlow literal_key must be a string if specified."
        if flow.attribute_name is not None:
            return (
                "LiteralLocationFlow of kind SUBSCRIPT cannot specify attribute_name."
            )

    expected_id = literal_location_flow_id(
        flow.module_id,
        flow.definition_id,
        flow.source_sha256,
        flow.write_location_id,
        flow.read_location_id,
        flow.base_name,
        flow.kind,
        flow.attribute_name,
        flow.literal_key,
        flow.literal_key_type,
    )
    if flow.flow_id != expected_id:
        return (
            f"LiteralLocationFlow.flow_id digest mismatch: "
            f"expected '{expected_id}', got '{flow.flow_id}'."
        )

    return None
