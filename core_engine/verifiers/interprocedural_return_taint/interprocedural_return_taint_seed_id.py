"""Deterministic SHA-256 ID generator for InterproceduralReturnTaintSeed."""

from hashlib import sha256


def interprocedural_return_taint_seed_id(
    return_binding_id: str,
    callee_taint_flow_id: str,
    return_site_id: str,
    call_edge_id: str,
    call_site_id: str,
    caller_call_value_id: str,
    caller_module_id: str,
    caller_source_sha256: str,
    callee_module_id: str,
    callee_source_sha256: str,
) -> str:
    """Compute deterministic SHA-256 digest ID for an interprocedural return taint seed."""

    payload = (
        f"{return_binding_id}:{callee_taint_flow_id}:{return_site_id}:"
        f"{call_edge_id}:{call_site_id}:{caller_call_value_id}:"
        f"{caller_module_id}:{caller_source_sha256}:"
        f"{callee_module_id}:{callee_source_sha256}"
    )
    return sha256(payload.encode("utf-8")).hexdigest()
