"""Contract error checker for MultiHopCycleEvidence."""

from .interprocedural_call_chain import InterproceduralCallChain
from .interprocedural_call_chain_contract_error import (
    interprocedural_call_chain_contract_error,
)
from .multi_hop_cycle_evidence import MultiHopCycleEvidence
from .multi_hop_cycle_evidence_id import multi_hop_cycle_evidence_id


def multi_hop_cycle_evidence_contract_error(
    cycle: MultiHopCycleEvidence,
) -> str | None:
    """Validate MultiHopCycleEvidence invariants."""

    if not isinstance(cycle.cycle_id, str) or len(cycle.cycle_id) != 64:
        return (
            "MultiHopCycleEvidence.cycle_id must be a 64-character SHA-256 hex string."
        )
    if not isinstance(cycle.cycle_module_id, str) or not cycle.cycle_module_id:
        return "MultiHopCycleEvidence.cycle_module_id must be a non-empty string."
    if not isinstance(cycle.cycle_definition_id, str) or not cycle.cycle_definition_id:
        return "MultiHopCycleEvidence.cycle_definition_id must be a non-empty string."
    if not isinstance(cycle.is_direct_recursion, bool):
        return "MultiHopCycleEvidence.is_direct_recursion must be a boolean."
    if not isinstance(cycle.call_chain, InterproceduralCallChain):
        return "MultiHopCycleEvidence.call_chain must be an InterproceduralCallChain."

    chain_err = interprocedural_call_chain_contract_error(cycle.call_chain)
    if chain_err is not None:
        return chain_err

    expected_id = multi_hop_cycle_evidence_id(
        cycle.cycle_module_id,
        cycle.cycle_definition_id,
        cycle.call_chain,
        cycle.is_direct_recursion,
    )
    if cycle.cycle_id != expected_id:
        return (
            f"MultiHopCycleEvidence.cycle_id digest mismatch: "
            f"expected '{expected_id}', got '{cycle.cycle_id}'."
        )

    return None
