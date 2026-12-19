"""Canonical identity for one cross-function parameter seed."""

import hashlib
import json

from .interprocedural_taint_seed import InterproceduralTaintSeed


def interprocedural_taint_seed_id(seed: InterproceduralTaintSeed) -> str:
    """Digest exact upstream flow, boundary, sources, and parameter owner."""

    payload = json.dumps(
        {
            "binding": [seed.binding_id, seed.call_edge_id, seed.call_site_id],
            "callee": [
                seed.callee_module_id,
                seed.callee_definition_id,
                seed.callee_source_sha256,
            ],
            "caller": [
                seed.caller_module_id,
                seed.caller_definition_id,
                seed.caller_source_sha256,
                seed.caller_sink_argument_index,
            ],
            "caller_definition_chain": seed.caller_definition_chain,
            "parameter": [
                seed.parameter_id,
                seed.parameter_name,
                seed.parameter_span.start_byte,
                seed.parameter_span.end_byte,
                seed.parameter_definition_id,
            ],
            "source": [
                seed.source_target_path,
                seed.source_span.start_byte,
                seed.source_span.end_byte,
            ],
            "upstream_taint_flow_id": seed.upstream_taint_flow_id,
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"interprocedural-taint-seed:{hashlib.sha256(payload).hexdigest()}"
