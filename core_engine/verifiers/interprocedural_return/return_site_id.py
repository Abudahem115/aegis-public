"""Deterministic ID generator for ReturnSite."""

from hashlib import sha256

from ...parsers import SourceSpan


def return_site_id(
    module_id: str,
    definition_id: str,
    source_sha256: str,
    return_span: SourceSpan,
) -> str:
    """Compute deterministic SHA-256 digest ID for a ReturnSite."""

    payload = (
        f"{module_id}:{definition_id}:{source_sha256}:"
        f"{return_span.start_byte}:{return_span.end_byte}"
    )
    return sha256(payload.encode("utf-8")).hexdigest()
