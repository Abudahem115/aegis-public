"""Deterministic SHA-256 ID generator for DynamicSemanticBoundary."""

import json
from hashlib import sha256

from ...parsers import SourceSpan
from .dynamic_boundary_kind import DynamicBoundaryKind


def dynamic_semantic_boundary_id(
    module_id: str,
    definition_id: str,
    source_sha256: str,
    kind: DynamicBoundaryKind,
    span: SourceSpan,
    target_expression: str | None,
) -> str:
    """Generate canonical SHA-256 identifier for a dynamic semantic boundary."""

    payload = {
        "module_id": module_id,
        "definition_id": definition_id,
        "source_sha256": source_sha256,
        "kind": kind.value,
        "span": {
            "start_byte": span.start_byte,
            "end_byte": span.end_byte,
            "start_line": span.start_line,
            "start_column": span.start_column,
            "end_line": span.end_line,
            "end_column": span.end_column,
        },
        "target_expression": target_expression,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
