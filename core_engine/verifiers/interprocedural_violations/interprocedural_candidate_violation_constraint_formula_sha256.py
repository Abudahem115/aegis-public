"""Canonical digest of the composed interprocedural candidate-violation formula."""

import hashlib
import json

from ..interprocedural_constraints import (
    interprocedural_candidate_path_constraint_formula_sha256,
)
from .interprocedural_candidate_violation_constraint import (
    InterproceduralCandidateViolationConstraint,
)


def interprocedural_candidate_violation_constraint_formula_sha256(
    constraint: InterproceduralCandidateViolationConstraint,
) -> str:
    """Digest language-neutral semantics without native solver printing."""

    payload = json.dumps(
        {
            "encoding_profile": constraint.encoding_profile,
            "path_formula_sha256": (
                interprocedural_candidate_path_constraint_formula_sha256(
                    constraint.path_constraint
                )
            ),
            "unsupported_reasons": list(constraint.unsupported_reasons),
            "violation_predicate_value": constraint.violation_predicate_value,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
