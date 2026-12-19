"""Deterministic full-field identity for project process evidence."""

import json
from dataclasses import asdict
from hashlib import sha256

from ..project_tracking.tracking_enum_value import tracking_enum_value
from .project_process_execution_evidence import ProjectProcessExecutionEvidence


def project_process_execution_evidence_id(
    value: ProjectProcessExecutionEvidence,
) -> str:
    """Hash the retained tracking result, context, policy, and assessments."""

    payload = asdict(value)
    payload.pop("result_id")
    return sha256(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            default=tracking_enum_value,
        ).encode("utf-8")
    ).hexdigest()
