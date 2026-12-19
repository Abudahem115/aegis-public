"""Canonical identity for one parser call site."""

import hashlib
import json

from ...parsers import CallGraphEdge


def call_site_id(edge: CallGraphEdge, caller_source_sha256: str) -> str:
    """Digest immutable caller provenance and exact parser call coordinates."""

    call = edge.call
    payload = json.dumps(
        {
            "caller_definition_id": edge.caller_definition_id,
            "caller_module_id": edge.caller_module_id,
            "caller_scope_id": edge.caller_scope_id,
            "caller_source_sha256": caller_source_sha256,
            "execution_kind": call.execution_kind.value,
            "span": [
                call.span.start_byte,
                call.span.end_byte,
                call.span.start_line,
                call.span.start_column,
                call.span.end_line,
                call.span.end_column,
            ],
            "target_path": call.target_path,
            "target_span": [
                call.target_span.start_byte,
                call.target_span.end_byte,
                call.target_span.start_line,
                call.target_span.start_column,
                call.target_span.end_line,
                call.target_span.end_column,
            ],
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"call-site:{hashlib.sha256(payload).hexdigest()}"
