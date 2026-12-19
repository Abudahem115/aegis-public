"""Deterministic SHA-256 ID generator for LiteralLocationFlow."""

import json
from hashlib import sha256

from .location_kind import LocationKind


def literal_location_flow_id(
    module_id: str,
    definition_id: str,
    source_sha256: str,
    write_location_id: str,
    read_location_id: str,
    base_name: str,
    kind: LocationKind,
    attribute_name: str | None,
    literal_key: str | None,
    literal_key_type: str | None,
) -> str:
    """Generate canonical SHA-256 identifier for a literal location flow."""

    payload = {
        "module_id": module_id,
        "definition_id": definition_id,
        "source_sha256": source_sha256,
        "write_location_id": write_location_id,
        "read_location_id": read_location_id,
        "base_name": base_name,
        "kind": kind.value,
        "attribute_name": attribute_name,
        "literal_key": literal_key,
        "literal_key_type": literal_key_type,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
