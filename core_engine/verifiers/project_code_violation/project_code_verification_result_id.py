"""Commit to every retained decision including UNKNOWN and non-findings."""

import json
from dataclasses import asdict
from hashlib import sha256

from ..project_tracking.tracking_enum_value import tracking_enum_value
from .project_code_verification_result import ProjectCodeVerificationResult


def project_code_verification_result_id(value: ProjectCodeVerificationResult) -> str:
    payload = asdict(value)
    payload.pop("result_id")
    return sha256(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            default=tracking_enum_value,
        ).encode()
    ).hexdigest()
