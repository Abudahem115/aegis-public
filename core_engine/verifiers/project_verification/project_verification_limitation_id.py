"""Deterministic SHA-256 ID generator for ProjectVerificationLimitation."""

import json
from hashlib import sha256

from .project_verification_limitation_scope import ProjectVerificationLimitationScope


def project_verification_limitation_id(
    scope: ProjectVerificationLimitationScope,
    rule_id: str,
    rule_version: str,
    candidate_id: str | None,
    reason_code: str,
    detail: str,
) -> str:
    """Generate canonical SHA-256 identifier for ProjectVerificationLimitation."""

    payload = {
        "scope": scope.value,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "candidate_id": candidate_id,
        "reason_code": reason_code,
        "detail": detail,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
