"""Full-field identity commitment, not a signature or authenticity proof."""

import json
from dataclasses import asdict
from hashlib import sha256

from ..project_tracking.tracking_enum_value import tracking_enum_value
from .project_code_control_evidence import ProjectCodeControlEvidence


def project_code_control_evidence_id(value: ProjectCodeControlEvidence) -> str:
    payload = asdict(value)
    payload.pop("evidence_id")
    return sha256(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            default=tracking_enum_value,
        ).encode()
    ).hexdigest()
