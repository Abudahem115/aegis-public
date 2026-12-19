"""Canonical identity of every copied prefix field, including uncertainty."""

import json
from dataclasses import asdict
from hashlib import sha256

from .project_code_path_constraint import ProjectCodePathConstraint


def project_code_path_constraint_id(constraint: ProjectCodePathConstraint) -> str:
    payload = asdict(constraint)
    payload.pop("constraint_id")
    return sha256(
        json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
    ).hexdigest()
