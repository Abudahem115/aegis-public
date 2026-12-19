"""Fail-closed exhaustive validation for project process evidence."""

import re

from ..interprocedural_multihop import (
    MultiHopCompleteness,
    MultiHopFlow,
    multi_hop_flow_contract_error,
)
from ..interprocedural_multihop.multi_hop_flow_order_key import multi_hop_flow_order_key
from ..interprocedural_multihop.project_multi_hop_taint_contract_error import (
    project_multi_hop_taint_contract_error,
)
from ..process_execution import (
    ProcessExecutionContext,
    process_execution_context_contract_error,
)
from ..project_tracking import PolicyTaintTrackingResult, ProjectTaintTrackingResult
from ..project_tracking.constants import (
    MAX_PROJECT_TRACKING_POLICIES,
    PROJECT_TAINT_TRACKING_SCHEMA_VERSION,
    PROJECT_TRACKING_LIMITATIONS,
)
from ..project_tracking.project_taint_tracking_result_id import (
    project_taint_tracking_result_id,
)
from ..project_verification.project_verification_input_module import (
    ProjectVerificationInputModule,
)
from ..taint import TaintPolicy, taint_policy_contract_error
from .constants import (
    MAX_PROJECT_PROCESS_ASSESSMENTS,
    PROJECT_PROCESS_EXECUTION_LIMITATIONS,
    PROJECT_PROCESS_EXECUTION_SCHEMA,
)
from .process_flow_assessment import ProcessFlowAssessment
from .process_flow_assessment_contract_error import (
    process_flow_assessment_contract_error,
)
from .process_flow_assessment_order_key import process_flow_assessment_order_key
from .project_process_contract_shape_matches import (
    project_process_contract_shape_matches,
)
from .project_process_execution_completeness import (
    project_process_execution_completeness,
)
from .project_process_execution_evidence import ProjectProcessExecutionEvidence
from .project_process_execution_evidence_id import (
    project_process_execution_evidence_id,
)
from .project_process_module_inventory_contract_error import (
    project_process_module_inventory_contract_error,
)


def project_process_execution_evidence_contract_error(
    value: object,
    expected_tracking_result: object,
    expected_context: object,
    expected_policy: object,
) -> str | None:
    """Validate exact upstream retention and one assessment per terminal flow."""

    if type(value) is not ProjectProcessExecutionEvidence:
        return f"Expected ProjectProcessExecutionEvidence, got {type(value).__name__}."
    result = value
    if type(expected_tracking_result) is not ProjectTaintTrackingResult:
        return "Expected tracking result has the wrong runtime type."
    if type(expected_context) is not ProcessExecutionContext:
        return "Expected process context has the wrong runtime type."
    if type(expected_policy) is not TaintPolicy:
        return "Expected taint policy has the wrong runtime type."
    context_error = process_execution_context_contract_error(expected_context)
    if context_error is not None:
        return context_error
    policy_error = taint_policy_contract_error(expected_policy)
    if policy_error is not None:
        return policy_error
    tracking = expected_tracking_result
    if (
        tracking.schema_version != PROJECT_TAINT_TRACKING_SCHEMA_VERSION
        or tracking.limitations != PROJECT_TRACKING_LIMITATIONS
        or type(tracking.modules) is not tuple
        or type(tracking.policies) is not tuple
        or not 1 <= len(tracking.policies) <= MAX_PROJECT_TRACKING_POLICIES
    ):
        return "Expected tracking result is not a canonical retained contract."
    if any(
        type(item) is not ProjectVerificationInputModule for item in tracking.modules
    ):
        return "Expected tracking module inventory contains a wrong runtime type."
    module_keys = tuple(
        (item.module_id, item.source_sha256) for item in tracking.modules
    )
    if (
        any(
            type(module_id) is not str
            or not module_id
            or "\x00" in module_id
            or type(source_sha256) is not str
            or re.fullmatch(r"[0-9a-f]{64}", source_sha256) is None
            for module_id, source_sha256 in module_keys
        )
        or module_keys != tuple(sorted(set(module_keys)))
        or len({module_id for module_id, _ in module_keys}) != len(module_keys)
    ):
        return "Expected tracking module inventory is malformed or unordered."
    if any(type(item) is not PolicyTaintTrackingResult for item in tracking.policies):
        return "Expected tracking policy inventory contains a wrong runtime type."
    try:
        if tracking.result_id != project_taint_tracking_result_id(tracking):
            return "Expected tracking identity does not match its retained content."
    except (AttributeError, TypeError, ValueError, RecursionError):
        return "Expected tracking content is malformed."
    selected = tuple(
        item for item in tracking.policies if item.policy == expected_policy
    )
    if len(selected) != 1 or not project_process_contract_shape_matches(
        selected[0].policy, expected_policy
    ):
        return "Expected policy is not uniquely and exactly retained by tracking."
    selected_tracking = selected[0]
    multi_hop_error = project_multi_hop_taint_contract_error(
        selected_tracking.multi_hop
    )
    if multi_hop_error is not None:
        return multi_hop_error
    if (
        type(selected_tracking.terminal_flows) is not tuple
        or any(
            type(flow) is not MultiHopFlow for flow in selected_tracking.terminal_flows
        )
        or len(selected_tracking.terminal_flows) > MAX_PROJECT_PROCESS_ASSESSMENTS
    ):
        return "Selected terminal flows must be a tuple."
    for flow in selected_tracking.terminal_flows:
        error = multi_hop_flow_contract_error(flow)
        if error is not None:
            return error
    expected_terminal = tuple(
        flow
        for flow in selected_tracking.multi_hop.flows
        if flow.sink_target_path in expected_policy.sink_call_targets
    )
    if selected_tracking.terminal_flows != expected_terminal:
        return "Selected terminal flows disagree with the requested sink subset."
    if result.schema_version != PROJECT_PROCESS_EXECUTION_SCHEMA:
        return "Project process evidence schema version is not canonical."
    if (
        not project_process_contract_shape_matches(
            result.tracking_result, expected_tracking_result
        )
        or result.tracking_result != expected_tracking_result
        or not project_process_contract_shape_matches(result.context, expected_context)
        or result.context != expected_context
        or not project_process_contract_shape_matches(result.policy, expected_policy)
        or result.policy != expected_policy
    ):
        return "Project process evidence changed retained tracking, context, or policy."
    if result.limitations != PROJECT_PROCESS_EXECUTION_LIMITATIONS:
        return "Project process evidence limitations are not canonical."
    inventory_error = project_process_module_inventory_contract_error(
        result, selected_tracking
    )
    if inventory_error is not None:
        return inventory_error
    if (
        type(result.assessments) is not tuple
        or len(result.assessments) > MAX_PROJECT_PROCESS_ASSESSMENTS
        or any(type(item) is not ProcessFlowAssessment for item in result.assessments)
    ):
        return "Process assessments must be a bounded explicitly ordered tuple."
    for assessment in result.assessments:
        error = process_flow_assessment_contract_error(assessment)
        if error is not None:
            return error
        matches = tuple(
            invocation
            for owner in result.process_modules
            if owner.module_id == assessment.flow.sink_module_id
            for invocation in owner.invocations
            if invocation.function_definition_id == assessment.flow.sink_definition_id
            and invocation.span == assessment.flow.sink_span
            and invocation.target_path == assessment.flow.sink_target_path
        )
        expected_invocation = matches[0] if len(matches) == 1 else None
        if (
            not project_process_contract_shape_matches(
                assessment.process_invocation, expected_invocation
            )
            or assessment.process_invocation != expected_invocation
        ):
            return "Assessment must exactly retain its uniquely matching module invocation."
    if result.assessments != tuple(
        sorted(result.assessments, key=process_flow_assessment_order_key)
    ):
        return "Process assessments must be explicitly ordered."
    if (
        type(result.completeness) is not MultiHopCompleteness
        or result.completeness
        is not project_process_execution_completeness(
            selected_tracking, result.assessments, result.process_modules
        )
    ):
        return (
            "Process evidence completeness must retain upstream and joined uncertainty."
        )
    assessment_ids = tuple(item.assessment_id for item in result.assessments)
    if len(assessment_ids) != len(set(assessment_ids)):
        return "Each process assessment identity may appear only once."
    retained_flows = tuple(item.flow for item in result.assessments)
    expected_flows = tuple(
        sorted(selected_tracking.terminal_flows, key=multi_hop_flow_order_key)
    )
    if len(retained_flows) != len(expected_flows) or not all(
        project_process_contract_shape_matches(actual, expected) and actual == expected
        for actual, expected in zip(retained_flows, expected_flows, strict=True)
    ):
        return "Process assessments must exhaustively retain every terminal flow."
    modules = {item.module_id: item.source_sha256 for item in tracking.modules}
    if any(
        modules.get(item.flow.source_module_id) != item.source_module_sha256
        or modules.get(item.flow.sink_module_id) != item.sink_module_sha256
        for item in result.assessments
    ):
        return "Process assessment module digests do not match tracking provenance."
    if (
        type(result.result_id) is not str
        or re.fullmatch(r"[0-9a-f]{64}", result.result_id) is None
        or result.result_id != project_process_execution_evidence_id(result)
    ):
        return "Project process evidence digest does not match its complete content."
    return None
