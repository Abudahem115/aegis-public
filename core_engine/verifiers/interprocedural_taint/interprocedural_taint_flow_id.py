"""Canonical identity for one seeded callee flow."""

import hashlib
import json

from .interprocedural_taint_flow import InterproceduralTaintFlow


def interprocedural_taint_flow_id(flow: InterproceduralTaintFlow) -> str:
    """Digest exact seed, callee, sink, and local definition evidence."""

    payload = json.dumps(
        {
            "boundary": [flow.binding_id, flow.call_edge_id],
            "callee": [
                flow.callee_module_id,
                flow.callee_definition_id,
                flow.callee_source_sha256,
            ],
            "callee_definition_chain": flow.callee_definition_chain,
            "seed_id": flow.seed_id,
            "sink": [
                flow.sink_target_path,
                flow.sink_span.start_byte,
                flow.sink_span.end_byte,
                flow.sink_argument_index,
            ],
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"interprocedural-taint-flow:{hashlib.sha256(payload).hexdigest()}"
