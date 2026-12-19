"""Commit to every retained tracking field, including uncertainty and policies."""

import json
from dataclasses import asdict
from hashlib import sha256

from .project_taint_tracking_result import ProjectTaintTrackingResult
from .tracking_enum_value import tracking_enum_value


def project_taint_tracking_result_id(result: ProjectTaintTrackingResult) -> str:
    """Hash canonical internal evidence, not an externally published serializer."""

    payload = asdict(result)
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
