"""Commit to the complete development finding and its conditional provenance."""

import json
from dataclasses import asdict
from hashlib import sha256

from ..project_tracking.tracking_enum_value import tracking_enum_value
from .project_code_finding import ProjectCodeFinding


def project_code_finding_id(value: ProjectCodeFinding) -> str:
    payload = asdict(value)
    payload.pop("finding_id")
    return sha256(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            default=tracking_enum_value,
        ).encode()
    ).hexdigest()
