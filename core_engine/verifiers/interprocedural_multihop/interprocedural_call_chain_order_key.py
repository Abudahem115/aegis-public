"""Deterministic sort key for InterproceduralCallChain."""

from .interprocedural_call_chain import InterproceduralCallChain


def interprocedural_call_chain_order_key(
    chain: InterproceduralCallChain,
) -> tuple[int, tuple[str, ...]]:
    """Sort key for InterproceduralCallChain."""

    return (
        chain.hop_count,
        tuple(h.hop_id for h in chain.hops),
    )
