"""Deterministic SHA-256 ID generator for ProjectMultiHopTaint."""

import json
from hashlib import sha256

from .multi_hop_completeness import MultiHopCompleteness
from .multi_hop_cycle_evidence import MultiHopCycleEvidence
from .multi_hop_flow import MultiHopFlow
from .multi_hop_intrinsic_reason import MultiHopIntrinsicReason


def project_multi_hop_taint_id(
    schema_version: str,
    flows: tuple[MultiHopFlow, ...],
    cycles: tuple[MultiHopCycleEvidence, ...],
    completeness: MultiHopCompleteness,
    intrinsic_uncertainty_reasons: tuple[MultiHopIntrinsicReason, ...],
    semantic_uncertainty_reasons: tuple[str, ...],
    resource_policy_sha256: str,
) -> str:
    """Generate canonical SHA-256 identifier for ProjectMultiHopTaint."""

    payload = {
        "schema_version": schema_version,
        "flows": [f.flow_id for f in flows],
        "cycles": [c.cycle_id for c in cycles],
        "completeness": completeness.value,
        "intrinsic_uncertainty_reasons": [
            r.value for r in intrinsic_uncertainty_reasons
        ],
        "semantic_uncertainty_reasons": list(semantic_uncertainty_reasons),
        "resource_policy_sha256": resource_policy_sha256,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
