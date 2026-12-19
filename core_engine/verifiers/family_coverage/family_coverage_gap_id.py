"""Deterministic identity for one aggregated family coverage gap."""

import json
from hashlib import sha256

from ...parsers import SourceSpan


def family_coverage_gap_id(
    cwe_id: str,
    module_id: str,
    reason_code: str,
    sample_span: SourceSpan,
    sample_target_path: tuple[str, ...] | None,
    occurrence_count: int,
    detail: str,
) -> str:
    """Hash every owned gap field using a stable JSON representation."""

    payload = {
        "cwe_id": cwe_id,
        "module_id": module_id,
        "reason_code": reason_code,
        "sample_span": {
            "start_byte": sample_span.start_byte,
            "end_byte": sample_span.end_byte,
            "start_line": sample_span.start_line,
            "start_column": sample_span.start_column,
            "end_line": sample_span.end_line,
            "end_column": sample_span.end_column,
        },
        "sample_target_path": sample_target_path,
        "occurrence_count": occurrence_count,
        "detail": detail,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return f"family-gap:{sha256(encoded).hexdigest()}"
