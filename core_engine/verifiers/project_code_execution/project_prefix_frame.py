"""Source coordinates for a single entry-to-selected-call prefix."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class ProjectPrefixFrame:
    module_id: str
    definition_id: str
    source_sha256: str
    function_span: SourceSpan
    call_span: SourceSpan
    incoming_hop_id: str | None
