"""Immutable caller-flow to callee-parameter seed evidence."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class InterproceduralTaintSeed:
    """Join one existing local flow to one exact M13.1 parameter binding."""

    seed_id: str
    binding_id: str
    call_edge_id: str
    call_site_id: str
    upstream_taint_flow_id: str
    caller_module_id: str
    caller_definition_id: str
    caller_source_sha256: str
    source_target_path: tuple[str, ...]
    source_span: SourceSpan
    caller_definition_chain: tuple[str, ...]
    caller_sink_argument_index: int
    callee_module_id: str
    callee_definition_id: str
    callee_source_sha256: str
    parameter_id: str
    parameter_name: str
    parameter_span: SourceSpan
    parameter_definition_id: str
