"""Immutable representation of a single procedure boundary transition."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .interprocedural_direction import InterproceduralDirection


@dataclass(frozen=True, slots=True)
class InterproceduralHop:
    """Explicit directed procedure-to-procedure edge."""

    hop_id: str
    from_module_id: str
    from_definition_id: str
    to_module_id: str
    to_definition_id: str
    direction: InterproceduralDirection
    call_site_span: SourceSpan
