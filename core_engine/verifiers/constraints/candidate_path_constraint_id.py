"""Stable identity derivation for one candidate path constraint."""

import hashlib
import json

from ..rules import RuleCandidate
from .constants import CANDIDATE_PATH_ENCODING_PROFILE


def candidate_path_constraint_id(
    candidate: RuleCandidate,
    source_sha256: str,
) -> str:
    """Bind constraint identity to rule, candidate, function, and source."""

    payload = json.dumps(
        {
            "candidate_id": candidate.candidate_id,
            "function_definition_id": candidate.function_definition_id,
            "module_id": candidate.module_id,
            "profile": CANDIDATE_PATH_ENCODING_PROFILE,
            "rule_id": candidate.rule_id,
            "rule_version": candidate.rule_version,
            "source_sha256": source_sha256,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"path:{hashlib.sha256(payload).hexdigest()}"
