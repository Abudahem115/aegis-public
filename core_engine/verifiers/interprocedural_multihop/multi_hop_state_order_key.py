"""Deterministic sort key for MultiHopState."""

from .multi_hop_state import MultiHopState


def multi_hop_state_order_key(
    state: MultiHopState,
) -> tuple[str, str, str, str, int, str]:
    """Sort key for MultiHopState."""

    return (
        state.current_module_id,
        state.current_definition_id,
        state.seed_signature,
        state.direction.value,
        state.hop_count,
        state.call_chain.chain_id,
    )
