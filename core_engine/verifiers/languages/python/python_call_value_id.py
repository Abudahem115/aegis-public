"""Deterministic call-value ID generator for Python call expressions."""

from hashlib import sha256

from ....parsers import SourceSpan


def python_call_value_id(
    module_id: str,
    definition_id: str,
    source_sha256: str,
    call_span: SourceSpan,
) -> str:
    """Compute deterministic SHA-256 digest ID for a caller call expression value."""

    payload = (
        f"{module_id}:{definition_id}:{source_sha256}:"
        f"{call_span.start_byte}:{call_span.end_byte}"
    )
    return sha256(payload.encode("utf-8")).hexdigest()
