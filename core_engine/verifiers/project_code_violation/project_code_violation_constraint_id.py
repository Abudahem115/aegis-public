"""Full-field digest of a conditional policy question, not an authenticity proof."""

import json
from dataclasses import asdict
from hashlib import sha256

from ..project_tracking.tracking_enum_value import tracking_enum_value
from .project_code_violation_constraint import ProjectCodeViolationConstraint


def project_code_violation_constraint_id(value: ProjectCodeViolationConstraint) -> str:
    payload = asdict(value)
    payload.pop("constraint_id")
    return sha256(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            default=tracking_enum_value,
        ).encode()
    ).hexdigest()
