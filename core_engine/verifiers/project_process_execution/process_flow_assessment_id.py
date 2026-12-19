"""Deterministic full-field identity for one process-flow assessment."""

import json
from dataclasses import asdict
from hashlib import sha256

from ..project_tracking.tracking_enum_value import tracking_enum_value
from .process_flow_assessment import ProcessFlowAssessment


def process_flow_assessment_id(value: ProcessFlowAssessment) -> str:
    """Hash every retained field except the derived identity."""

    payload = asdict(value)
    payload.pop("assessment_id")
    return sha256(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            default=tracking_enum_value,
        ).encode("utf-8")
    ).hexdigest()
