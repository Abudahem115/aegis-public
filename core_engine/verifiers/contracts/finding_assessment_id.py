"""Canonical identity for one exact finding assessment."""

import hashlib
import json

from .constraint_evaluation import ConstraintEvaluation
from .constraint_evaluation_sha256 import constraint_evaluation_sha256
from .finding_constants import FINDING_ASSESSMENT_SCHEMA_VERSION


def finding_assessment_id(
    evaluation: ConstraintEvaluation,
    witness_id: str,
) -> str:
    """Bind assessment identity to exact solver evaluation and witness identity."""

    payload = json.dumps(
        {
            "evaluation_sha256": constraint_evaluation_sha256(evaluation),
            "schema_version": FINDING_ASSESSMENT_SCHEMA_VERSION,
            "witness_id": witness_id,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"assessment:{hashlib.sha256(payload).hexdigest()}"
