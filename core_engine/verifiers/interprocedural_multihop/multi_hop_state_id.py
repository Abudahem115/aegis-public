"""Deterministic SHA-256 ID generator for MultiHopState."""

import json
from hashlib import sha256

from .interprocedural_call_chain import InterproceduralCallChain
from .interprocedural_direction import InterproceduralDirection
from .multi_hop_completeness import MultiHopCompleteness
from .multi_hop_intrinsic_reason import MultiHopIntrinsicReason


def multi_hop_state_id(
    current_module_id: str,
    current_definition_id: str,
    seed_signature: str,
    direction: InterproceduralDirection,
    call_chain: InterproceduralCallChain,
    hop_count: int,
    readiness_id: str,
    completeness: MultiHopCompleteness,
    intrinsic_uncertainty_reasons: tuple[MultiHopIntrinsicReason, ...],
    semantic_uncertainty_reasons: tuple[str, ...],
    source_provenance: str,
    analysis_context_digest: str,
    policy_version: str,
) -> str:
    """Generate canonical SHA-256 identifier for a MultiHopState."""

    payload = {
        "current_module_id": current_module_id,
        "current_definition_id": current_definition_id,
        "seed_signature": seed_signature,
        "direction": direction.value,
        "call_chain_id": call_chain.chain_id,
        "hop_count": hop_count,
        "readiness_id": readiness_id,
        "completeness": completeness.value,
        "intrinsic_uncertainty_reasons": [
            r.value for r in intrinsic_uncertainty_reasons
        ],
        "semantic_uncertainty_reasons": list(semantic_uncertainty_reasons),
        "source_provenance": source_provenance,
        "analysis_context_digest": analysis_context_digest,
        "policy_version": policy_version,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
