"""Deterministic SHA-256 ID generator for ProjectInterproceduralReturnTaint."""

import json
from hashlib import sha256

from .interprocedural_return_taint_completeness import (
    InterproceduralReturnTaintCompleteness,
)
from .interprocedural_return_taint_flow import InterproceduralReturnTaintFlow
from .interprocedural_return_taint_seed import InterproceduralReturnTaintSeed
from .interprocedural_return_taint_uncertainty import (
    InterproceduralReturnTaintUncertainty,
)


def project_interprocedural_return_taint_id(
    schema_version: str,
    call_graph_digest: str,
    policy_digest: str,
    seeds: tuple[InterproceduralReturnTaintSeed, ...],
    flows: tuple[InterproceduralReturnTaintFlow, ...],
    uncertainties: tuple[InterproceduralReturnTaintUncertainty, ...],
    completeness: InterproceduralReturnTaintCompleteness,
) -> str:
    """Compute deterministic SHA-256 digest ID for project return taint result."""

    payload = json.dumps(
        {
            "schema_version": schema_version,
            "call_graph_digest": call_graph_digest,
            "policy_digest": policy_digest,
            "seeds": [s.seed_id for s in seeds],
            "flows": [f.flow_id for f in flows],
            "uncertainties": [
                [u.seed_id, u.caller_module_id, u.reason] for u in uncertainties
            ],
            "completeness": completeness.value,
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return sha256(payload).hexdigest()
