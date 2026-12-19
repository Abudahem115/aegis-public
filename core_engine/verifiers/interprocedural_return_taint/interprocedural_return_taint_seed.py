"""Immutable seed linking a callee taint flow to caller call-value expression."""

from dataclasses import dataclass

from .interprocedural_return_taint_completeness import (
    InterproceduralReturnTaintCompleteness,
)


@dataclass(frozen=True, slots=True)
class InterproceduralReturnTaintSeed:
    """Provenance tracking for tainted return value transferred across calls."""

    seed_id: str
    return_binding_id: str
    callee_taint_flow_id: str
    return_site_id: str
    call_edge_id: str
    call_site_id: str
    caller_call_value_id: str
    caller_module_id: str
    caller_source_sha256: str
    callee_module_id: str
    callee_source_sha256: str
    completeness: InterproceduralReturnTaintCompleteness
