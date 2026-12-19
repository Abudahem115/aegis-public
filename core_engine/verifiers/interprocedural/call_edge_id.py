"""Canonical identity for one supplied CallGraph edge."""

import hashlib
import json
from collections.abc import Mapping

from ...parsers import CallGraphEdge
from .call_site_id import call_site_id


def call_edge_id(
    edge: CallGraphEdge,
    source_sha256_by_module_id: Mapping[str, str],
) -> str:
    """Digest one call-site resolution with both source identities."""

    caller_sha256 = source_sha256_by_module_id[edge.caller_module_id]
    callee_sha256 = (
        source_sha256_by_module_id[edge.callee.module_id]
        if edge.callee is not None
        else None
    )
    payload = json.dumps(
        {
            "call_site_id": call_site_id(edge, caller_sha256),
            "callee": (
                [
                    edge.callee.module_id,
                    edge.callee.definition_id,
                    edge.callee.qualified_name,
                    callee_sha256,
                ]
                if edge.callee is not None
                else None
            ),
            "reason": edge.reason.value,
            "status": edge.status.value,
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"call-edge:{hashlib.sha256(payload).hexdigest()}"
