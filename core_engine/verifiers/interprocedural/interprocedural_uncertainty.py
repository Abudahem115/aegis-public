"""Call-scoped interprocedural uncertainty evidence."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class InterproceduralUncertainty:
    """Explain why one selected call boundary was not fully mapped."""

    call_edge_id: str
    call_site_id: str
    caller_module_id: str
    caller_definition_id: str | None
    callee_module_id: str
    callee_definition_id: str
    caller_source_sha256: str
    callee_source_sha256: str
    call_span: SourceSpan
    reason: str
