"""Deterministic SHA-256 ID generator for MultiHopProcessJoinResult."""

import json
from hashlib import sha256

from .multi_hop_process_evidence import MultiHopProcessEvidence
from .multi_hop_process_join_completeness import MultiHopProcessJoinCompleteness
from .multi_hop_process_join_uncertainty import MultiHopProcessJoinUncertainty


def multi_hop_process_join_result_id(
    schema_version: str,
    multi_hop_result_id: str,
    evidence: tuple[MultiHopProcessEvidence, ...],
    uncertainties: tuple[MultiHopProcessJoinUncertainty, ...],
    completeness: MultiHopProcessJoinCompleteness,
    limitations: tuple[str, ...],
) -> str:
    """Generate canonical SHA-256 identifier for MultiHopProcessJoinResult."""

    payload = {
        "schema_version": schema_version,
        "multi_hop_result_id": multi_hop_result_id,
        "evidence_ids": [value.evidence_id for value in evidence],
        "uncertainty_ids": [value.uncertainty_id for value in uncertainties],
        "completeness": completeness.value,
        "limitations": list(limitations),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
