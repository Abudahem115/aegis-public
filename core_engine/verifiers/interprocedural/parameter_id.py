"""Canonical identity for one copied callee parameter."""

import hashlib
import json

from ...parsers import SourceSpan
from .parameter_kind import ParameterKind


def parameter_id(
    module_id: str,
    definition_id: str,
    source_sha256: str,
    name: str,
    kind: ParameterKind,
    position: int,
    span: SourceSpan,
) -> str:
    """Digest a parameter's exact declaration and source provenance."""

    payload = json.dumps(
        {
            "definition_id": definition_id,
            "kind": kind.value,
            "module_id": module_id,
            "name": name,
            "position": position,
            "source_sha256": source_sha256,
            "span": [
                span.start_byte,
                span.end_byte,
                span.start_line,
                span.start_column,
                span.end_line,
                span.end_column,
            ],
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"parameter:{hashlib.sha256(payload).hexdigest()}"
