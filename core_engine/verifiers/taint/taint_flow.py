"""Immutable evidence for one possible source-to-sink flow."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class TaintFlow:
    """One conservative local value-flow path, not a vulnerability finding."""

    flow_id: str
    source_target_path: tuple[str, ...]
    source_span: SourceSpan
    sink_target_path: tuple[str, ...]
    sink_span: SourceSpan
    sink_argument_index: int
    definition_chain: tuple[str, ...]
