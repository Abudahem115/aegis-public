"""Keep transport hops out of the existing terminal-process join."""

from dataclasses import replace

from ..interprocedural_multihop import (
    ProjectMultiHopTaint,
    validate_project_multi_hop_taint,
)
from ..interprocedural_multihop.project_multi_hop_taint_id import (
    project_multi_hop_taint_id,
)
from ..project_tracking import PolicyTaintTrackingResult


def terminal_process_tracking_projection(
    selected: PolicyTaintTrackingResult,
) -> ProjectMultiHopTaint:
    """Retain upstream uncertainty while selecting only requested terminal sinks."""

    result = replace(selected.multi_hop, flows=selected.terminal_flows)
    result = replace(
        result,
        result_id=project_multi_hop_taint_id(
            result.schema_version,
            result.flows,
            result.cycles,
            result.completeness,
            result.intrinsic_uncertainty_reasons,
            result.semantic_uncertainty_reasons,
            result.resource_policy_sha256,
        ),
    )
    validate_project_multi_hop_taint(result)
    return result
