"""Return binding connecting a callee ReturnSite to a caller call-expression site."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .return_binding_completeness import ReturnBindingCompleteness


@dataclass(frozen=True)
class ReturnBinding:
    """Neutral return binding between callee return and caller call site."""

    binding_id: str
    call_edge_id: str
    call_graph_digest: str

    callee_module_id: str
    callee_definition_id: str
    callee_source_sha256: str
    return_site_id: str
    return_span: SourceSpan
    returned_expression_span: SourceSpan | None

    caller_module_id: str
    caller_definition_id: str
    caller_source_sha256: str
    call_site_id: str
    call_span: SourceSpan
    caller_call_value_id: str

    completeness: ReturnBindingCompleteness
