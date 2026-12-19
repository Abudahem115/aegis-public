"""Contract error checker for InterproceduralCallChain."""

from .interprocedural_call_chain import InterproceduralCallChain
from .interprocedural_call_chain_id import interprocedural_call_chain_id
from .interprocedural_hop_contract_error import (
    interprocedural_hop_contract_error,
)
from .limits import MAX_INTERPROCEDURAL_DEPTH


def interprocedural_call_chain_contract_error(
    chain: InterproceduralCallChain,
) -> str | None:
    """Validate InterproceduralCallChain invariants."""

    if not isinstance(chain.chain_id, str) or len(chain.chain_id) != 64:
        return "InterproceduralCallChain.chain_id must be a 64-character SHA-256 hex string."
    if not isinstance(chain.hops, tuple):
        return "InterproceduralCallChain.hops must be a tuple."
    if not isinstance(chain.hop_count, int) or chain.hop_count < 0:
        return "InterproceduralCallChain.hop_count must be a non-negative integer."
    if chain.hop_count != len(chain.hops):
        return "InterproceduralCallChain.hop_count must equal len(hops)."
    if chain.hop_count > MAX_INTERPROCEDURAL_DEPTH:
        return (
            f"InterproceduralCallChain.hop_count {chain.hop_count} exceeds "
            f"maximum depth {MAX_INTERPROCEDURAL_DEPTH}."
        )

    for hop in chain.hops:
        err = interprocedural_hop_contract_error(hop)
        if err is not None:
            return err

    expected_id = interprocedural_call_chain_id(chain.hops, chain.hop_count)
    if chain.chain_id != expected_id:
        return (
            f"InterproceduralCallChain.chain_id digest mismatch: "
            f"expected '{expected_id}', got '{chain.chain_id}'."
        )

    return None
