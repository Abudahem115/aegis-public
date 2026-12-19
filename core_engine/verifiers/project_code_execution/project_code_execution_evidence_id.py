"""Bind every retained field; a digest is consistency, not authentication."""

import json
from dataclasses import asdict
from hashlib import sha256

from ..project_tracking.tracking_enum_value import tracking_enum_value
from .project_code_execution_evidence import ProjectCodeExecutionEvidence


def project_code_execution_evidence_id(result: ProjectCodeExecutionEvidence) -> str:
    """Hash the canonical internal contract, including uncertainty and context."""

    payload = asdict(result)
    payload.pop("evidence_id")
    return sha256(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            default=tracking_enum_value,
        ).encode("utf-8")
    ).hexdigest()
