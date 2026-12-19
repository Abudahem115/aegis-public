"""Immutable cycle evidence recorded during multi-hop traversal."""

from dataclasses import dataclass

from .interprocedural_call_chain import InterproceduralCallChain


@dataclass(frozen=True, slots=True)
class MultiHopCycleEvidence:
    """Proof of direct self-recursion or mutual recursion / cycle in call chain."""

    cycle_id: str
    cycle_module_id: str
    cycle_definition_id: str
    call_chain: InterproceduralCallChain
    is_direct_recursion: bool
