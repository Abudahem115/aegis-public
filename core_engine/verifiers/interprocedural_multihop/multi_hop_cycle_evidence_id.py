"""Deterministic SHA-256 ID generator for MultiHopCycleEvidence."""

import json
from hashlib import sha256

from .interprocedural_call_chain import InterproceduralCallChain


def multi_hop_cycle_evidence_id(
    cycle_module_id: str,
    cycle_definition_id: str,
    call_chain: InterproceduralCallChain,
    is_direct_recursion: bool,
) -> str:
    """Generate canonical SHA-256 identifier for MultiHopCycleEvidence."""

    payload = {
        "cycle_module_id": cycle_module_id,
        "cycle_definition_id": cycle_definition_id,
        "call_chain_id": call_chain.chain_id,
        "is_direct_recursion": is_direct_recursion,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
