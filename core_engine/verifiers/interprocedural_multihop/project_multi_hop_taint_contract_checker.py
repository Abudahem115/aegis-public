"""Contract checker for ProjectMultiHopTaint."""

from .constants import MULTI_HOP_SCHEMA_VERSION
from .limits import (
    MAX_CALL_CHAINS_PER_PROJECT,
    MAX_CYCLE_RECORDS_PER_PROJECT,
    MAX_EVIDENCE_RECORDS_PER_PROJECT,
)
from .multi_hop_completeness import MultiHopCompleteness
from .multi_hop_cycle_evidence_contract_error import (
    multi_hop_cycle_evidence_contract_error,
)
from .multi_hop_cycle_evidence_order_key import (
    multi_hop_cycle_evidence_order_key,
)
from .multi_hop_flow_contract_error import multi_hop_flow_contract_error
from .multi_hop_flow_order_key import multi_hop_flow_order_key
from .multi_hop_intrinsic_reason import MultiHopIntrinsicReason
from .project_multi_hop_taint import ProjectMultiHopTaint
from .project_multi_hop_taint_id import project_multi_hop_taint_id


def project_multi_hop_taint_contract_checker(
    project_multi_hop: ProjectMultiHopTaint,
) -> str | None:
    """Validate global invariants on ProjectMultiHopTaint."""

    if (
        not isinstance(project_multi_hop.schema_version, str)
        or project_multi_hop.schema_version != MULTI_HOP_SCHEMA_VERSION
    ):
        return (
            f"ProjectMultiHopTaint.schema_version must be '{MULTI_HOP_SCHEMA_VERSION}'."
        )
    if (
        not isinstance(project_multi_hop.result_id, str)
        or len(project_multi_hop.result_id) != 64
    ):
        return (
            "ProjectMultiHopTaint.result_id must be a 64-character SHA-256 hex string."
        )
    if not isinstance(project_multi_hop.completeness, MultiHopCompleteness):
        return (
            "ProjectMultiHopTaint.completeness must be a MultiHopCompleteness member."
        )
    if not isinstance(project_multi_hop.flows, tuple):
        return "ProjectMultiHopTaint.flows must be a tuple."
    if len(project_multi_hop.flows) > MAX_EVIDENCE_RECORDS_PER_PROJECT:
        return (
            f"ProjectMultiHopTaint has {len(project_multi_hop.flows)} flows, "
            f"exceeding limit {MAX_EVIDENCE_RECORDS_PER_PROJECT}."
        )
    if not isinstance(project_multi_hop.cycles, tuple):
        return "ProjectMultiHopTaint.cycles must be a tuple."
    if len(project_multi_hop.cycles) > MAX_CYCLE_RECORDS_PER_PROJECT:
        return (
            f"ProjectMultiHopTaint has {len(project_multi_hop.cycles)} cycles, "
            f"exceeding limit {MAX_CYCLE_RECORDS_PER_PROJECT}."
        )
    distinct_chain_ids = {
        flow.call_chain.chain_id for flow in project_multi_hop.flows
    } | {cycle.call_chain.chain_id for cycle in project_multi_hop.cycles}
    if len(distinct_chain_ids) > MAX_CALL_CHAINS_PER_PROJECT:
        return (
            f"ProjectMultiHopTaint references {len(distinct_chain_ids)} distinct "
            f"call chains across flows and cycles, exceeding limit "
            f"{MAX_CALL_CHAINS_PER_PROJECT}."
        )

    for flow in project_multi_hop.flows:
        err = multi_hop_flow_contract_error(flow)
        if err is not None:
            return err

    sorted_flows = tuple(sorted(project_multi_hop.flows, key=multi_hop_flow_order_key))
    if project_multi_hop.flows != sorted_flows:
        return "ProjectMultiHopTaint.flows must be canonically ordered."

    for cycle in project_multi_hop.cycles:
        err = multi_hop_cycle_evidence_contract_error(cycle)
        if err is not None:
            return err

    sorted_cycles = tuple(
        sorted(project_multi_hop.cycles, key=multi_hop_cycle_evidence_order_key)
    )
    if project_multi_hop.cycles != sorted_cycles:
        return "ProjectMultiHopTaint.cycles must be canonically ordered."

    if not isinstance(project_multi_hop.intrinsic_uncertainty_reasons, tuple):
        return "ProjectMultiHopTaint.intrinsic_uncertainty_reasons must be a tuple."
    for r in project_multi_hop.intrinsic_uncertainty_reasons:
        if not isinstance(r, MultiHopIntrinsicReason):
            return f"ProjectMultiHopTaint contains invalid intrinsic uncertainty reason: {r!r}."

    if not isinstance(project_multi_hop.semantic_uncertainty_reasons, tuple):
        return "ProjectMultiHopTaint.semantic_uncertainty_reasons must be a tuple."
    for s in project_multi_hop.semantic_uncertainty_reasons:
        if not isinstance(s, str) or not s:
            return "ProjectMultiHopTaint.semantic_uncertainty_reasons must contain non-empty strings."

    expected_id = project_multi_hop_taint_id(
        project_multi_hop.schema_version,
        project_multi_hop.flows,
        project_multi_hop.cycles,
        project_multi_hop.completeness,
        project_multi_hop.intrinsic_uncertainty_reasons,
        project_multi_hop.semantic_uncertainty_reasons,
        project_multi_hop.resource_policy_sha256,
    )
    if project_multi_hop.result_id != expected_id:
        return (
            f"ProjectMultiHopTaint.result_id digest mismatch: "
            f"expected '{expected_id}', got '{project_multi_hop.result_id}'."
        )

    return None
