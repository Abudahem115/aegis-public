"""Refuse to run unless the engine is exactly the frozen candidate.

Fails closed and reports every mismatch at once rather than the first. A
partial match is the dangerous case: an operator who sees only "image ID
differs" may retag and retry, when the real problem was that the source
content moved too.
"""

import hashlib
from pathlib import Path

from .engine_content_hash import engine_content_hash
from .frozen_candidate import FrozenCandidate
from .preflight_error import PreflightError


def verify_engine_identity(
    candidate: FrozenCandidate,
    *,
    source_root: str,
    observed_image_id: str,
    signature_bundle_path: str,
    public_key_path: str,
) -> None:
    """Raise PreflightError listing every identity that does not match."""

    problems: list[str] = []

    content_hash, file_count = engine_content_hash(source_root)
    if content_hash != candidate.engine_content_sha256:
        problems.append(
            "engine content hash differs: expected "
            f"{candidate.engine_content_sha256}, observed {content_hash}"
        )
    if file_count != candidate.engine_file_count:
        problems.append(
            f"engine file count differs: expected {candidate.engine_file_count}, "
            f"observed {file_count}"
        )
    if observed_image_id != candidate.image_id:
        problems.append(
            f"image id differs: expected {candidate.image_id}, "
            f"observed {observed_image_id}"
        )
    bundle_digest = _file_sha256(signature_bundle_path)
    if bundle_digest != candidate.signature_bundle_sha256:
        problems.append(
            "signature bundle digest differs: expected "
            f"{candidate.signature_bundle_sha256}, observed {bundle_digest}"
        )
    key_digest = _file_sha256(public_key_path)
    if key_digest != candidate.public_key_sha256:
        problems.append(
            "public key digest differs from the independently published "
            f"fingerprint: expected {candidate.public_key_sha256}, observed "
            f"{key_digest}"
        )
    if problems:
        raise PreflightError(
            "The engine under test is not the frozen candidate; no scored run "
            "may proceed. " + "; ".join(problems)
        )


def _file_sha256(path: str) -> str:
    """Return the sha256 of one file, or a marker when it is unreadable."""

    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return "<unreadable>"
