"""Deterministic SHA-256 ID generator for InterproceduralReturnTaintFlow."""

from hashlib import sha256

from ...parsers import SourceSpan


def interprocedural_return_taint_flow_id(
    seed_id: str,
    caller_module_id: str,
    caller_definition_id: str,
    caller_source_sha256: str,
    caller_call_value_id: str,
    target_variable_name: str | None,
    target_span: SourceSpan,
    sink_kind: str,
) -> str:
    """Compute deterministic SHA-256 digest ID for a return taint flow."""

    payload = (
        f"{seed_id}:{caller_module_id}:{caller_definition_id}:{caller_source_sha256}:"
        f"{caller_call_value_id}:{target_variable_name or ''}:{target_span.start_byte}:"
        f"{target_span.end_byte}:{sink_kind}"
    )
    return sha256(payload.encode("utf-8")).hexdigest()
