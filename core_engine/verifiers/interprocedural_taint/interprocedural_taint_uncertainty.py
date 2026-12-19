"""Selected-binding-scoped security bridge uncertainty."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class InterproceduralTaintUncertainty:
    """Explain why one selected binding or derived seed was not decided."""

    binding_id: str
    seed_id: str | None
    call_edge_id: str
    caller_module_id: str
    caller_definition_id: str | None
    callee_module_id: str
    callee_definition_id: str
    reason: str
