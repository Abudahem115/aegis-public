"""Validate exact source/policy binding and exhaustive terminal selection."""

from operator import attrgetter

from ...exceptions import VerifierContractError
from ...parsers import CallGraph
from ..interprocedural import (
    InterproceduralFlow,
    InterproceduralModuleInput,
    call_graph_sha256,
)
from ..interprocedural_multihop import validate_project_multi_hop_taint
from ..interprocedural_multihop.project_multi_hop_taint import ProjectMultiHopTaint
from ..interprocedural_return_taint.project_interprocedural_return_taint import (
    ProjectInterproceduralReturnTaint,
)
from ..interprocedural_taint.project_interprocedural_taint import (
    ProjectInterproceduralTaint,
)
from ..project_verification.project_verification_input_module import (
    ProjectVerificationInputModule,
)
from ..taint import TaintPolicy, taint_policy_sha256, validate_taint_policy
from .build_transport_taint_policy import build_transport_taint_policy
from .constants import (
    MAX_PROJECT_TRACKING_POLICIES,
    PROJECT_TAINT_TRACKING_SCHEMA_VERSION,
    PROJECT_TRACKING_LIMITATIONS,
)
from .policy_taint_tracking_result import PolicyTaintTrackingResult
from .project_taint_tracking_result import ProjectTaintTrackingResult
from .project_taint_tracking_result_id import project_taint_tracking_result_id


def validate_project_taint_tracking_result(
    result: ProjectTaintTrackingResult,
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
    flow: InterproceduralFlow,
    requested_policies: tuple[TaintPolicy, ...],
    expected_policies: tuple[PolicyTaintTrackingResult, ...],
) -> None:
    """Reject omitted terminal evidence even if its outer digest was recomputed.

    This verifies structural consistency, not authenticity of externally supplied
    evidence. The producer validates the analysis contracts at their boundaries.
    """

    if not isinstance(result, ProjectTaintTrackingResult):
        raise VerifierContractError("Expected ProjectTaintTrackingResult.")
    if (
        not isinstance(requested_policies, tuple)
        or not 1 <= len(requested_policies) <= MAX_PROJECT_TRACKING_POLICIES
    ):
        raise VerifierContractError("Expected the exact bounded policy request.")
    for policy in requested_policies:
        validate_taint_policy(policy)
    expected_modules = tuple(
        ProjectVerificationInputModule(item.module.module_id, item.snapshot.sha256)
        for item in sorted(inputs, key=attrgetter("module.module_id"))
    )
    digest = call_graph_sha256(graph, inputs)
    if (
        result.schema_version != PROJECT_TAINT_TRACKING_SCHEMA_VERSION
        or result.modules != expected_modules
        or result.call_graph_sha256 != digest
        or result.limitations != PROJECT_TRACKING_LIMITATIONS
        or not isinstance(result.policies, tuple)
        or not 1 <= len(result.policies) <= MAX_PROJECT_TRACKING_POLICIES
        or any(
            not isinstance(item, PolicyTaintTrackingResult)
            or not isinstance(item.forward_taint, ProjectInterproceduralTaint)
            or not isinstance(
                item.return_taint, ProjectInterproceduralReturnTaint
            )
            or not isinstance(item.multi_hop, ProjectMultiHopTaint)
            for item in result.policies
        )
    ):
        raise VerifierContractError(
            "Tracking source identity, limits or contract disagree."
        )
    identities = tuple(item.policy.policy_id for item in result.policies)
    if identities != tuple(sorted(set(identities))):
        raise VerifierContractError(
            "Tracking policies must have sorted unique identities."
        )
    if tuple(item.policy for item in result.policies) != tuple(
        sorted(requested_policies, key=attrgetter("policy_id"))
    ):
        raise VerifierContractError(
            "Tracking results omit or change a requested policy."
        )
    module_ids = {item.module_id for item in expected_modules}
    for item in result.policies:
        validate_taint_policy(item.policy)
        expected_transport = build_transport_taint_policy(
            item.policy, inputs, graph, flow
        )
        if item.transport_policy != expected_transport:
            raise VerifierContractError(
                "Transport policy is not derived from this policy and graph."
            )
        policy_digest = taint_policy_sha256(expected_transport)
        if (
            item.forward_taint.policy_sha256 != policy_digest
            or item.forward_taint.call_graph_sha256 != digest
            or item.forward_taint.interprocedural_flow_id != flow.result_id
            or item.forward_taint.selected_binding_ids
            != tuple(sorted(binding.binding_id for binding in flow.bindings))
            or item.return_taint.policy_digest != policy_digest
            or item.return_taint.call_graph_digest != digest
        ):
            raise VerifierContractError(
                "Tracking worklist provenance was mixed or omitted."
            )
        validate_project_multi_hop_taint(item.multi_hop)
        if any(
            trace.source_module_id not in module_ids
            or trace.sink_module_id not in module_ids
            or trace.source_target_path not in item.policy.source_call_targets
            or trace.sink_target_path not in expected_transport.sink_call_targets
            for trace in item.multi_hop.flows
        ):
            raise VerifierContractError("Tracking flow escapes its project or policy.")
        expected_terminals = tuple(
            trace
            for trace in item.multi_hop.flows
            if trace.sink_target_path in item.policy.sink_call_targets
        )
        if item.terminal_flows != expected_terminals:
            raise VerifierContractError(
                "Terminal tracking evidence must be exhaustive and exact."
            )
    if result.policies != expected_policies:
        raise VerifierContractError(
            "Tracking evidence differs from the independently derived result."
        )
    if result.result_id != project_taint_tracking_result_id(result):
        raise VerifierContractError("Tracking result digest mismatch.")
