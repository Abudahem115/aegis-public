"""Deterministic sort key for MultiHopCycleEvidence."""

from .multi_hop_cycle_evidence import MultiHopCycleEvidence


def multi_hop_cycle_evidence_order_key(
    cycle: MultiHopCycleEvidence,
) -> tuple[str, str, bool, str]:
    """Sort key for MultiHopCycleEvidence."""

    return (
        cycle.cycle_module_id,
        cycle.cycle_definition_id,
        cycle.is_direct_recursion,
        cycle.call_chain.chain_id,
    )
