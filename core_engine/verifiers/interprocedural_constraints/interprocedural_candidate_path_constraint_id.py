"""Stable identity derivation for one interprocedural candidate path constraint."""

import hashlib
import json

from ..interprocedural_rules import InterproceduralRuleCandidate
from .constants import INTERPROCEDURAL_CANDIDATE_PATH_ENCODING_PROFILE


def interprocedural_candidate_path_constraint_id(
    candidate: InterproceduralRuleCandidate,
    source_sha256: str,
) -> str:
    """Bind constraint identity to rule, candidate, terminal function, and source."""

    payload = json.dumps(
        {
            "candidate_id": candidate.candidate_id,
            "function_definition_id": candidate.evidence.multi_hop_flow.sink_definition_id,
            "module_id": candidate.evidence.process_module_id,
            "profile": INTERPROCEDURAL_CANDIDATE_PATH_ENCODING_PROFILE,
            "rule_id": candidate.rule_id,
            "rule_version": candidate.rule_version,
            "source_sha256": source_sha256,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"interprocedural-path:{hashlib.sha256(payload).hexdigest()}"
