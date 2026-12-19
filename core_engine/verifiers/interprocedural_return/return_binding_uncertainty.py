"""Uncertainty recorded during interprocedural return mapping."""

from dataclasses import dataclass


@dataclass(frozen=True)
class ReturnBindingUncertainty:
    """Explicit uncertainty fact recorded during return binding analysis."""

    call_edge_id: str
    callee_module_id: str
    reason: str
