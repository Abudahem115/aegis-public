"""Canonical digest of the composed candidate-violation formula."""

import hashlib
import json

from ..constraints import candidate_path_constraint_formula_sha256
from .candidate_violation_constraint import CandidateViolationConstraint


def candidate_violation_constraint_formula_sha256(
    constraint: CandidateViolationConstraint,
) -> str:
    """Digest language-neutral semantics without native solver printing."""

    payload = json.dumps(
        {
            "encoding_profile": constraint.encoding_profile,
            "path_formula_sha256": candidate_path_constraint_formula_sha256(
                constraint.path_constraint
            ),
            "unsupported_reasons": list(constraint.unsupported_reasons),
            "violation_predicate_value": constraint.violation_predicate_value,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
