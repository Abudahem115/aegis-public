"""Deterministic SHA-256 ID generator for InterproceduralRuleResult."""

import json
from hashlib import sha256

from ..contracts import VerificationExecutionStatus
from ..interprocedural_multihop_process_evidence import MultiHopProcessJoinUncertainty
from .interprocedural_rule_candidate import InterproceduralRuleCandidate
from .interprocedural_rule_exclusion import InterproceduralRuleExclusion


def interprocedural_rule_result_id(
    rule_result_schema_version: str,
    multi_hop_result_id: str,
    rule_id: str,
    rule_version: str,
    cwe_id: str,
    execution_status: VerificationExecutionStatus,
    candidates: tuple[InterproceduralRuleCandidate, ...],
    exclusions: tuple[InterproceduralRuleExclusion, ...],
    uncertainties: tuple[MultiHopProcessJoinUncertainty, ...],
) -> str:
    """Generate canonical SHA-256 identifier for InterproceduralRuleResult."""

    payload = {
        "rule_result_schema_version": rule_result_schema_version,
        "multi_hop_result_id": multi_hop_result_id,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "cwe_id": cwe_id,
        "execution_status": execution_status.value,
        "candidate_ids": [value.candidate_id for value in candidates],
        "exclusion_ids": [value.exclusion_id for value in exclusions],
        "uncertainty_ids": [value.uncertainty_id for value in uncertainties],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
