"""Canonical identity for one explicit caller value expression."""

import hashlib
import json

from ...parsers import SourceSpan


def argument_value_id(
    module_id: str,
    source_sha256: str,
    span: SourceSpan,
) -> str:
    """Digest the source-owned value span without retaining source text."""

    payload = json.dumps(
        {
            "module_id": module_id,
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
    return f"argument-value:{hashlib.sha256(payload).hexdigest()}"
