"""Deterministic SHA-256 ID generator for ProjectVerificationInput."""

import json
from hashlib import sha256

from ...parsers import LanguageId
from .project_verification_input_module import ProjectVerificationInputModule


def project_verification_input_id(
    input_schema_version: str,
    language_id: LanguageId,
    modules: tuple[ProjectVerificationInputModule, ...],
) -> str:
    """Generate canonical SHA-256 identifier for ProjectVerificationInput."""

    payload = {
        "input_schema_version": input_schema_version,
        "language_id": language_id.value,
        "modules": [[m.module_id, m.source_sha256] for m in modules],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
