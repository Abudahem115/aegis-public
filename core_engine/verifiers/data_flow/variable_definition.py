"""Immutable local variable definition fact."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .definition_kind import DefinitionKind


@dataclass(frozen=True, slots=True)
class VariableDefinition:
    """One provenance-bound local definition attached to a CFG node."""

    definition_id: str
    name: str
    kind: DefinitionKind
    cfg_node_id: str
    span: SourceSpan
