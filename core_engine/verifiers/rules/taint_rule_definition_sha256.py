"""Canonical semantic digest for one validated taint rule definition."""

import json
from hashlib import sha256

from ..taint import taint_policy_sha256
from .taint_rule_definition import TaintRuleDefinition


def taint_rule_definition_sha256(rule: TaintRuleDefinition) -> str:
    """Bind rule identity to policy and sink-selection semantics."""

    payload = {
        "rule_schema_version": rule.rule_schema_version,
        "rule_id": rule.rule_id,
        "rule_version": rule.rule_version,
        "cwe_id": rule.cwe_id,
        "language_id": rule.language_id.value,
        "title": rule.title,
        "analysis_profile_id": rule.analysis_profile_id,
        "analysis_profile_version": rule.analysis_profile_version,
        "taint_policy_sha256": taint_policy_sha256(rule.taint_policy),
        "sinks": [
            {
                "target_path": list(sink.target_path),
                "argument_indices": list(sink.argument_indices),
            }
            for sink in rule.sinks
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
