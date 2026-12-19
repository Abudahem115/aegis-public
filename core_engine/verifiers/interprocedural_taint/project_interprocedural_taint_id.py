"""Canonical identity for one complete M13.2 result."""

import hashlib
import json

from .project_interprocedural_taint import ProjectInterproceduralTaint


def project_interprocedural_taint_id(
    result: ProjectInterproceduralTaint,
) -> str:
    """Digest exact upstream provenance, selection, facts, and uncertainty."""

    payload = json.dumps(
        {
            "call_graph_sha256": result.call_graph_sha256,
            "completeness": result.completeness.value,
            "flows": [value.flow_id for value in result.flows],
            "interprocedural_flow_id": result.interprocedural_flow_id,
            "interprocedural_taint_schema_version": (
                result.interprocedural_taint_schema_version
            ),
            "language_id": result.language_id.value,
            "limitations": result.limitations,
            "policy": [
                result.policy_id,
                result.policy_version,
                result.policy_sha256,
            ],
            "seeds": [value.seed_id for value in result.seeds],
            "selected_binding_ids": result.selected_binding_ids,
            "uncertainties": [
                [
                    value.binding_id,
                    value.seed_id,
                    value.call_edge_id,
                    value.caller_module_id,
                    value.caller_definition_id,
                    value.callee_module_id,
                    value.callee_definition_id,
                    value.reason,
                ]
                for value in result.uncertainties
            ],
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"project-interprocedural-taint:{hashlib.sha256(payload).hexdigest()}"
