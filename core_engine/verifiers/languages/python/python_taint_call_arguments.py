"""Copied Python call argument coordinates for taint analysis."""

from dataclasses import dataclass

from ....parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class PythonTaintCallArguments:
    """One relevant call and its source-ordered argument spans."""

    call_span: SourceSpan
    cfg_node_id: str
    argument_spans: tuple[SourceSpan, ...]
