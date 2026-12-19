"""Immutable sequence of interprocedural hops."""

from dataclasses import dataclass

from .interprocedural_hop import InterproceduralHop


@dataclass(frozen=True, slots=True)
class InterproceduralCallChain:
    """Ordered chain of interprocedural transitions."""

    chain_id: str
    hops: tuple[InterproceduralHop, ...]
    hop_count: int
