"""Deterministic ID generator for ReturnBinding."""

from hashlib import sha256

from ...parsers import SourceSpan


def return_binding_id(
    call_edge_id: str,
    call_graph_digest: str,
    callee_module_id: str,
    callee_definition_id: str,
    callee_source_sha256: str,
    return_site_id: str,
    return_span: SourceSpan,
    returned_expression_span: SourceSpan | None,
    caller_module_id: str,
    caller_definition_id: str,
    caller_source_sha256: str,
    call_site_id: str,
    call_span: SourceSpan,
    caller_call_value_id: str,
) -> str:
    """Compute deterministic SHA-256 digest ID for a ReturnBinding."""

    ret_expr_str = (
        f"{returned_expression_span.start_byte}:{returned_expression_span.end_byte}"
        if returned_expression_span is not None
        else "none"
    )
    payload = (
        f"{call_edge_id}:{call_graph_digest}:"
        f"{callee_module_id}:{callee_definition_id}:{callee_source_sha256}:"
        f"{return_site_id}:{return_span.start_byte}:{return_span.end_byte}:{ret_expr_str}:"
        f"{caller_module_id}:{caller_definition_id}:{caller_source_sha256}:"
        f"{call_site_id}:{call_span.start_byte}:{call_span.end_byte}:{caller_call_value_id}"
    )
    return sha256(payload.encode("utf-8")).hexdigest()
