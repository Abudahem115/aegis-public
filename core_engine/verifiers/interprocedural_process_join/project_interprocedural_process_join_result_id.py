"""Canonical deterministic ID for ProjectInterproceduralProcessJoinResult."""

import hashlib
import json

from .project_interprocedural_process_join_result import (
    ProjectInterproceduralProcessJoinResult,
)


def project_interprocedural_process_join_result_id(
    result: ProjectInterproceduralProcessJoinResult,
) -> str:
    """Digest exact upstream provenance, matches, evidence, and uncertainty."""

    payload = json.dumps(
        {
            "call_graph_sha256": result.call_graph_sha256,
            "completeness": result.completeness.value,
            "context": [
                result.context_id,
                result.context_version,
                result.context_sha256,
            ],
            "evidence": [value.evidence_id for value in result.evidence],
            "interprocedural_taint_result_id": (result.interprocedural_taint_result_id),
            "join_schema_version": result.join_schema_version,
            "language_id": result.language_id.value,
            "limitations": result.limitations,
            "matches": [value.match_id for value in result.matches],
            "platform_profile": result.platform_profile.value,
            "policy": [
                result.policy_id,
                result.policy_version,
                result.policy_sha256,
            ],
            "uncertainties": [
                [
                    value.callee_module_id,
                    value.interprocedural_flow_id,
                    value.reason,
                ]
                for value in result.uncertainties
            ],
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"project-interprocedural-process-join:{hashlib.sha256(payload).hexdigest()}"
