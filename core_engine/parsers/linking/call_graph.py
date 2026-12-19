"""Immutable deterministic project call graph."""

from dataclasses import dataclass

from ..foundation import LanguageId
from .call_graph_edge import CallGraphEdge


@dataclass(frozen=True, slots=True)
class CallGraph:
    """All resolved and unresolved calls for one language-specific link run."""

    language_id: LanguageId
    module_ids: tuple[str, ...]
    edges: tuple[CallGraphEdge, ...]
