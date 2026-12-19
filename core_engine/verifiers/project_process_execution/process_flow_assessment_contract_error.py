"""Fail-closed validation for one process-flow assessment."""

import re

from ...parsers import SourceSpan
from ..interprocedural_multihop import MultiHopFlow, multi_hop_flow_contract_error
from ..process_execution import (
    ProcessControlKind,
    ProcessInvocationEvaluation,
    process_invocation_evaluation_contract_error,
)
from .constants import (
    MAX_PROJECT_PROCESS_REASON_CODE_LENGTH,
    MAX_PROJECT_PROCESS_REASON_CODES,
)
from .process_flow_assessment import ProcessFlowAssessment
from .process_flow_assessment_id import process_flow_assessment_id
from .process_flow_status import ProcessFlowStatus


def process_flow_assessment_contract_error(value: object) -> str | None:
    """Return the first malformed identity, correlation, or uncertainty field."""

    if type(value) is not ProcessFlowAssessment:
        return f"Expected ProcessFlowAssessment, got {type(value).__name__}."
    assessment = value
    if (
        type(assessment.assessment_id) is not str
        or re.fullmatch(r"[0-9a-f]{64}", assessment.assessment_id) is None
        or type(assessment.flow) is not MultiHopFlow
        or type(assessment.source_module_sha256) is not str
        or re.fullmatch(r"[0-9a-f]{64}", assessment.source_module_sha256) is None
        or type(assessment.sink_module_sha256) is not str
        or re.fullmatch(r"[0-9a-f]{64}", assessment.sink_module_sha256) is None
        or (
            assessment.process_invocation is not None
            and type(assessment.process_invocation) is not ProcessInvocationEvaluation
        )
        or (
            assessment.operand_span is not None
            and type(assessment.operand_span) is not SourceSpan
        )
        or (
            assessment.argv_index is not None
            and (type(assessment.argv_index) is not int or assessment.argv_index < 0)
        )
        or type(assessment.control_kind) is not ProcessControlKind
        or type(assessment.status) is not ProcessFlowStatus
    ):
        return "Process-flow identity, digest, span, index, or enum type is malformed."
    flow_error = multi_hop_flow_contract_error(assessment.flow)
    if flow_error is not None:
        return flow_error
    if (
        type(assessment.reason_codes) is not tuple
        or len(assessment.reason_codes) > MAX_PROJECT_PROCESS_REASON_CODES
        or any(
            type(reason) is not str
            or not reason
            or "\x00" in reason
            or len(reason) > MAX_PROJECT_PROCESS_REASON_CODE_LENGTH
            for reason in assessment.reason_codes
        )
        or assessment.reason_codes != tuple(sorted(set(assessment.reason_codes)))
    ):
        return "Process-flow reasons must be a bounded unique ordered tuple."
    invocation = assessment.process_invocation
    if invocation is not None:
        invocation_error = process_invocation_evaluation_contract_error(invocation)
        if invocation_error is not None:
            return invocation_error
        if (
            invocation.function_definition_id != assessment.flow.sink_definition_id
            or invocation.span != assessment.flow.sink_span
            or invocation.target_path != assessment.flow.sink_target_path
        ):
            return "Process invocation does not match the exact terminal flow sink."
    if assessment.status is ProcessFlowStatus.UNKNOWN:
        if (
            assessment.control_kind is not ProcessControlKind.UNKNOWN
            or assessment.operand_span is not None
            or assessment.argv_index is not None
            or not assessment.reason_codes
        ):
            return "UNKNOWN must retain an unknown role, no operand, and a reason."
    else:
        if (
            invocation is None
            or assessment.operand_span is None
            or assessment.control_kind is ProcessControlKind.UNKNOWN
        ):
            return "CONTEXT_BOUND requires an invocation, operand, and known role."
        operand = assessment.operand_span
        if (
            any(
                type(item) is not int or item < 0
                for item in (
                    operand.start_byte,
                    operand.end_byte,
                    operand.start_line,
                    operand.start_column,
                    operand.end_line,
                    operand.end_column,
                )
            )
            or operand.end_byte <= operand.start_byte
            or (operand.end_line, operand.end_column)
            < (operand.start_line, operand.start_column)
            or operand.start_byte < invocation.span.start_byte
            or operand.end_byte > invocation.span.end_byte
        ):
            return "CONTEXT_BOUND operand span must be a valid part of the invocation."
        matching_evidence = tuple(
            evidence
            for evidence in invocation.evidence
            if evidence.source_target_path == assessment.flow.source_target_path
            and evidence.source_span == assessment.flow.source_span
            and evidence.sink_argument_index == assessment.flow.sink_argument_index
            and evidence.argv_index == assessment.argv_index
            and evidence.control_kind is assessment.control_kind
        )
        if len(matching_evidence) != 1:
            return "CONTEXT_BOUND requires exactly one matching process role evidence."
        if (
            assessment.control_kind is ProcessControlKind.EXECUTABLE_SELECTION
            and assessment.argv_index not in {None, 0}
        ):
            return "Executable selection may only identify argv zero or a text operand."
        # A text operand with an explicit executable override can be argument
        # control without an argv index. Its source adapter owns that proof.
    if assessment.assessment_id != process_flow_assessment_id(assessment):
        return "Process-flow assessment digest does not match its complete content."
    return None
