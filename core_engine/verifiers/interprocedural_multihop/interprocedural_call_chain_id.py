"""Deterministic SHA-256 ID generator for InterproceduralCallChain."""

import json
from hashlib import sha256

from .interprocedural_hop import InterproceduralHop


def interprocedural_call_chain_id(
    hops: tuple[InterproceduralHop, ...],
    hop_count: int,
) -> str:
    """Generate canonical SHA-256 identifier for an interprocedural call chain."""

    payload = {
        "hops": [h.hop_id for h in hops],
        "hop_count": hop_count,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
