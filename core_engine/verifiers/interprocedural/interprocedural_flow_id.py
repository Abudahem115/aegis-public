"""Canonical identity for an M13.1 project result."""

import hashlib
import json

from .interprocedural_flow import InterproceduralFlow


def interprocedural_flow_id(result: InterproceduralFlow) -> str:
    """Digest exact project provenance, bindings, and scoped uncertainty."""

    payload = json.dumps(
        {
            "bindings": [value.binding_id for value in result.bindings],
            "call_graph_sha256": result.call_graph_sha256,
            "completeness": result.completeness.value,
            "evaluated_call_edge_ids": result.evaluated_call_edge_ids,
            "interprocedural_schema_version": (result.interprocedural_schema_version),
            "language_id": result.language_id.value,
            "limitations": result.limitations,
            "modules": [
                [value.module_id, value.path, value.source_sha256]
                for value in result.modules
            ],
            "uncertainties": [
                [
                    value.call_edge_id,
                    value.call_site_id,
                    value.caller_module_id,
                    value.caller_definition_id,
                    value.callee_module_id,
                    value.callee_definition_id,
                    value.caller_source_sha256,
                    value.callee_source_sha256,
                    value.call_span.start_byte,
                    value.call_span.end_byte,
                    value.reason,
                ]
                for value in result.uncertainties
            ],
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"interprocedural-flow:{hashlib.sha256(payload).hexdigest()}"
