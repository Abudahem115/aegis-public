"""Immutable reason preventing complete cross-function process join."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class InterproceduralProcessJoinUncertainty:
    """Explicit uncertainty preventing complete process join."""

    interprocedural_flow_id: str
    callee_module_id: str
    reason: str
