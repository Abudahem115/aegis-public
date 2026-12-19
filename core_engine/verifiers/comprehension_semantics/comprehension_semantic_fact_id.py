"""Deterministic SHA-256 ID generator for ComprehensionSemanticFact."""

import json
from hashlib import sha256

from ...parsers import SourceSpan
from .comprehension_binding import ComprehensionBinding
from .comprehension_kind import ComprehensionKind


def comprehension_semantic_fact_id(
    module_id: str,
    definition_id: str,
    source_sha256: str,
    kind: ComprehensionKind,
    span: SourceSpan,
    result_expression_span: SourceSpan,
    key_expression_span: SourceSpan | None,
    bindings: tuple[ComprehensionBinding, ...],
) -> str:
    """Generate canonical SHA-256 identifier for a comprehension semantic fact."""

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
        "result_expression_span": {
            "start_byte": result_expression_span.start_byte,
            "end_byte": result_expression_span.end_byte,
            "start_line": result_expression_span.start_line,
            "start_column": result_expression_span.start_column,
            "end_line": result_expression_span.end_line,
            "end_column": result_expression_span.end_column,
        },
        "key_expression_span": (
            {
                "start_byte": key_expression_span.start_byte,
                "end_byte": key_expression_span.end_byte,
                "start_line": key_expression_span.start_line,
                "start_column": key_expression_span.start_column,
                "end_line": key_expression_span.end_line,
                "end_column": key_expression_span.end_column,
            }
            if key_expression_span is not None
            else None
        ),
        "bindings": [
            {
                "target_name": b.target_name,
                "target_span": {
                    "start_byte": b.target_span.start_byte,
                    "end_byte": b.target_span.end_byte,
                    "start_line": b.target_span.start_line,
                    "start_column": b.target_span.start_column,
                    "end_line": b.target_span.end_line,
                    "end_column": b.target_span.end_column,
                },
            }
            for b in bindings
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
