"""Canonical digest for one immutable constraint evaluation."""

import hashlib
import json

from .constraint_evaluation import ConstraintEvaluation


def constraint_evaluation_sha256(evaluation: ConstraintEvaluation) -> str:
    """Digest exact solver provenance and outcome without native values."""

    payload = json.dumps(
        {
            "constraint_id": evaluation.constraint_id,
            "constraint_kind": evaluation.constraint_kind.value,
            "encoding_profile": evaluation.encoding_profile,
            "formula_sha256": evaluation.formula_sha256,
            "reason": evaluation.reason,
            "solver_name": evaluation.solver_name,
            "solver_resource_limit": evaluation.solver_resource_limit,
            "solver_result": evaluation.solver_result.value,
            "solver_timeout_ms": evaluation.solver_timeout_ms,
            "solver_version": evaluation.solver_version,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
