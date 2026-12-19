"""Deterministic SHA-256 ID generator for ExceptionSemanticBoundary."""

import json
from hashlib import sha256

from ...parsers import SourceSpan
from .exception_construct_kind import ExceptionConstructKind


def exception_semantic_boundary_id(
    module_id: str,
    definition_id: str,
    source_sha256: str,
    construct_kind: ExceptionConstructKind,
    span: SourceSpan,
    owning_try_boundary_id: str | None,
) -> str:
    """Generate canonical SHA-256 identifier for an exception semantic boundary."""

    payload = {
        "module_id": module_id,
        "definition_id": definition_id,
        "source_sha256": source_sha256,
        "construct_kind": construct_kind.value,
        "span": {
            "start_byte": span.start_byte,
            "end_byte": span.end_byte,
            "start_line": span.start_line,
            "start_column": span.start_column,
            "end_line": span.end_line,
            "end_column": span.end_column,
        },
        "owning_try_boundary_id": owning_try_boundary_id,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
