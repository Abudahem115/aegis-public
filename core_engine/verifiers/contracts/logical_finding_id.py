"""Canonical logical identity for one copied candidate-local Finding."""

import hashlib
import json

from ...parsers import SourceSpan


def logical_finding_id(
    finding_schema_version: str,
    rule_id: str,
    rule_version: str,
    cwe_id: str,
    candidate_id: str,
    constraint_id: str,
    source_sha256: str,
    sink_span: SourceSpan,
) -> str:
    """Identify one logical Finding independently from solver implementation."""

    payload = json.dumps(
        {
            "candidate_id": candidate_id,
            "constraint_id": constraint_id,
            "cwe_id": cwe_id,
            "finding_schema_version": finding_schema_version,
            "rule_id": rule_id,
            "rule_version": rule_version,
            "sink_span": [
                sink_span.start_byte,
                sink_span.end_byte,
                sink_span.start_line,
                sink_span.start_column,
                sink_span.end_line,
                sink_span.end_column,
            ],
            "source_sha256": source_sha256,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"finding:{hashlib.sha256(payload).hexdigest()}"
