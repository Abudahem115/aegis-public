"""Deterministic SHA-256 ID generator for MultiHopProcessEvidence."""

import json
from hashlib import sha256

from ..interprocedural_multihop import MultiHopFlow
from ..process_execution import ProcessInvocationEvaluation
from .constants import MULTI_HOP_PROCESS_EVIDENCE_SCHEMA_VERSION
from .multi_hop_process_evidence_completeness import (
    MultiHopProcessEvidenceCompleteness,
)


def multi_hop_process_evidence_id(
    multi_hop_flow: MultiHopFlow,
    process_invocation: ProcessInvocationEvaluation,
    process_module_id: str,
    process_source_sha256: str,
    process_context_sha256: str,
    completeness: MultiHopProcessEvidenceCompleteness,
) -> str:
    """Generate canonical SHA-256 identifier for MultiHopProcessEvidence."""

    payload = {
        "schema_version": MULTI_HOP_PROCESS_EVIDENCE_SCHEMA_VERSION,
        "multi_hop_flow_id": multi_hop_flow.flow_id,
        "call_chain_id": multi_hop_flow.call_chain.chain_id,
        "process_invocation_evaluation_id": process_invocation.evaluation_id,
        "process_module_id": process_module_id,
        "process_source_sha256": process_source_sha256,
        "process_context_sha256": process_context_sha256,
        "completeness": completeness.value,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
