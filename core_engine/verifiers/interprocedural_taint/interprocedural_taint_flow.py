"""Immutable seeded callee-parameter to sink evidence."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class InterproceduralTaintFlow:
    """Carry one exact seed through reusable callee Data Flow to a sink."""

    flow_id: str
    seed_id: str
    binding_id: str
    call_edge_id: str
    callee_module_id: str
    callee_definition_id: str
    callee_source_sha256: str
    sink_target_path: tuple[str, ...]
    sink_span: SourceSpan
    sink_argument_index: int
    callee_definition_chain: tuple[str, ...]
