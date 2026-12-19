"""Commit to the reviewed profile and mathematical Boolean/string formula."""

import json
from hashlib import sha256

from .project_code_path_constraint import ProjectCodePathConstraint


def project_code_path_formula_sha256(constraint: ProjectCodePathConstraint) -> str:
    payload = {
        "profile": constraint.encoding_profile,
        "source_symbol": constraint.source_symbol_id,
        "guards": tuple(
            (item.kind, item.string_value, item.constant_value, item.expected_value)
            for item in constraint.predicates
        ),
        "unsupported_reasons": constraint.unsupported_reasons,
    }
    return sha256(
        json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
    ).hexdigest()
