"""The frozen pilot candidate's identity, as recorded in protocol section 2.1."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class FrozenCandidate:
    """Every identity a scored run must match before it may execute."""

    engine_commit: str
    engine_content_sha256: str
    engine_file_count: int
    image_id: str
    signature_bundle_sha256: str
    public_key_sha256: str
    worker_protocol_evidence: str
    protocol_version: str
