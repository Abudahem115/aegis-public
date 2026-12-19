"""Deterministic SHA-256 ID generator for InterproceduralHop."""

import json
from hashlib import sha256

from ...parsers import SourceSpan
from .interprocedural_direction import InterproceduralDirection


def interprocedural_hop_id(
    from_module_id: str,
    from_definition_id: str,
    to_module_id: str,
    to_definition_id: str,
    direction: InterproceduralDirection,
    call_site_span: SourceSpan,
) -> str:
    """Generate canonical SHA-256 identifier for an interprocedural hop."""

    payload = {
        "from_module_id": from_module_id,
        "from_definition_id": from_definition_id,
        "to_module_id": to_module_id,
        "to_definition_id": to_definition_id,
        "direction": direction.value,
        "call_site_span": {
            "start_byte": call_site_span.start_byte,
            "end_byte": call_site_span.end_byte,
            "start_line": call_site_span.start_line,
            "start_column": call_site_span.start_column,
            "end_line": call_site_span.end_line,
            "end_column": call_site_span.end_column,
        },
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
