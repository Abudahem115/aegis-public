"""Immutable local variable use fact."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class VariableUse:
    """One local read attached to the CFG node where evaluation occurs."""

    use_id: str
    name: str
    cfg_node_id: str
    span: SourceSpan
