"""Canonical digest of the exact language-neutral interprocedural formula."""

import hashlib
import json

from .interprocedural_candidate_path_constraint import (
    InterproceduralCandidatePathConstraint,
)


def interprocedural_candidate_path_constraint_formula_sha256(
    constraint: InterproceduralCandidatePathConstraint,
) -> str:
    """Digest formula semantics independently from native solver printing."""

    payload = json.dumps(
        {
            "encoding_profile": constraint.encoding_profile,
            "paths": [
                [
                    [literal.predicate_id, literal.expected_value]
                    for literal in path.literals
                ]
                for path in constraint.paths
            ],
            "predicates": [
                {
                    "constant_value": predicate.constant_value,
                    "kind": predicate.kind.value,
                    "predicate_id": predicate.predicate_id,
                }
                for predicate in constraint.predicates
            ],
            "unsupported_reasons": list(constraint.unsupported_reasons),
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
