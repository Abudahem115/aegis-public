"""Deterministic SHA-256 ID generator for LiteralValueLocation."""

import json
from hashlib import sha256

from ...parsers import SourceSpan
from .location_access_kind import LocationAccessKind
from .location_kind import LocationKind


def literal_value_location_id(
    module_id: str,
    definition_id: str,
    source_sha256: str,
    base_name: str,
    kind: LocationKind,
    access_kind: LocationAccessKind,
    attribute_name: str | None,
    literal_key: str | None,
    literal_key_type: str | None,
    span: SourceSpan,
    value_expression_span: SourceSpan | None,
) -> str:
    """Generate canonical SHA-256 identifier for a literal value location."""

    payload = {
        "module_id": module_id,
        "definition_id": definition_id,
        "source_sha256": source_sha256,
        "base_name": base_name,
        "kind": kind.value,
        "access_kind": access_kind.value,
        "attribute_name": attribute_name,
        "literal_key": literal_key,
        "literal_key_type": literal_key_type,
        "span": {
            "start_byte": span.start_byte,
            "end_byte": span.end_byte,
            "start_line": span.start_line,
            "start_column": span.start_column,
            "end_line": span.end_line,
            "end_column": span.end_column,
        },
        "value_expression_span": (
            {
                "start_byte": value_expression_span.start_byte,
                "end_byte": value_expression_span.end_byte,
                "start_line": value_expression_span.start_line,
                "start_column": value_expression_span.start_column,
                "end_line": value_expression_span.end_line,
                "end_column": value_expression_span.end_column,
            }
            if value_expression_span is not None
            else None
        ),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
