"""Fail-closed checks for one process invocation evaluation."""

import re

from ...parsers import SourceSpan
from .constants import PROCESS_INVOCATION_SCHEMA_VERSION
from .limits import (
    MAX_PROCESS_EVIDENCE_PER_INVOCATION,
    MAX_PROCESS_REASON_CODE_LENGTH,
    MAX_PROCESS_REASON_CODES_PER_INVOCATION,
)
from .process_arguments_shape import ProcessArgumentsShape
from .process_control_kind import ProcessControlKind
from .process_control_kind_order_key import process_control_kind_order_key
from .process_executable_resolution import ProcessExecutableResolution
from .process_executable_source import ProcessExecutableSource
from .process_execution_completeness import ProcessExecutionCompleteness
from .process_invocation_api import ProcessInvocationAPI
from .process_invocation_evaluation import ProcessInvocationEvaluation
from .process_invocation_evaluation_id import process_invocation_evaluation_id
from .process_shell_mode import ProcessShellMode
from .process_taint_evidence import ProcessTaintEvidence
from .process_taint_evidence_contract_error import (
    process_taint_evidence_contract_error,
)
from .process_taint_evidence_order_key import process_taint_evidence_order_key


def process_invocation_evaluation_contract_error(
    evaluation: object,
) -> str | None:
    """Return the first invocation-contract violation, or None."""

    if not isinstance(evaluation, ProcessInvocationEvaluation):
        return f"Expected ProcessInvocationEvaluation, got {type(evaluation).__name__}."
    if (
        evaluation.invocation_schema_version != PROCESS_INVOCATION_SCHEMA_VERSION
        or not isinstance(evaluation.evaluation_id, str)
        or re.fullmatch(r"process-invocation:[0-9a-f]{64}", evaluation.evaluation_id)
        is None
        or not isinstance(evaluation.function_definition_id, str)
        or not evaluation.function_definition_id
        or "\x00" in evaluation.function_definition_id
        or not isinstance(evaluation.target_path, tuple)
        or not evaluation.target_path
        or any(
            not isinstance(part, str) or not part or "\x00" in part
            for part in evaluation.target_path
        )
        or not isinstance(evaluation.span, SourceSpan)
        or not isinstance(evaluation.api, ProcessInvocationAPI)
        or not isinstance(evaluation.shell_mode, ProcessShellMode)
        or not isinstance(evaluation.arguments_shape, ProcessArgumentsShape)
        or not isinstance(evaluation.executable_source, ProcessExecutableSource)
        or not isinstance(evaluation.executable_resolution, ProcessExecutableResolution)
        or not isinstance(evaluation.completeness, ProcessExecutionCompleteness)
    ):
        return "Process invocation identity, span, or semantic enums are malformed."
    expected_targets = {
        ProcessInvocationAPI.RUN: ("subprocess", "run"),
        ProcessInvocationAPI.POPEN: ("subprocess", "Popen"),
        ProcessInvocationAPI.CALL: ("subprocess", "call"),
        ProcessInvocationAPI.CHECK_CALL: ("subprocess", "check_call"),
        ProcessInvocationAPI.CHECK_OUTPUT: ("subprocess", "check_output"),
    }
    if evaluation.target_path != expected_targets[evaluation.api]:
        return "Process invocation API does not match its exact target path."
    span = evaluation.span
    if (
        any(
            isinstance(value, bool) or not isinstance(value, int) or value < 0
            for value in (
                span.start_byte,
                span.end_byte,
                span.start_line,
                span.start_column,
                span.end_line,
                span.end_column,
            )
        )
        or span.end_byte <= span.start_byte
        or (span.end_line, span.end_column) < (span.start_line, span.start_column)
    ):
        return "Process invocation span is malformed."
    if (
        not isinstance(evaluation.control_kinds, tuple)
        or any(
            not isinstance(value, ProcessControlKind)
            for value in evaluation.control_kinds
        )
        or evaluation.control_kinds
        != tuple(
            sorted(set(evaluation.control_kinds), key=process_control_kind_order_key)
        )
    ):
        return "Process control kinds must be unique and explicitly ordered."
    if (
        not isinstance(evaluation.evidence, tuple)
        or len(evaluation.evidence) > MAX_PROCESS_EVIDENCE_PER_INVOCATION
        or any(
            not isinstance(value, ProcessTaintEvidence) for value in evaluation.evidence
        )
    ):
        return "Process evidence must be a bounded tuple of contract values."
    for evidence in evaluation.evidence:
        error = process_taint_evidence_contract_error(evidence)
        if error is not None:
            return error
    if evaluation.evidence != tuple(
        sorted(evaluation.evidence, key=process_taint_evidence_order_key)
    ):
        return "Process taint evidence must be explicitly ordered."
    flow_ids = tuple(value.taint_flow_id for value in evaluation.evidence)
    if len(flow_ids) != len(set(flow_ids)):
        return "Each upstream taint flow must appear once per process invocation."
    expected_controls = tuple(
        sorted(
            {value.control_kind for value in evaluation.evidence},
            key=process_control_kind_order_key,
        )
    )
    if evaluation.control_kinds != expected_controls:
        return "Process control kinds do not match copied taint evidence."
    if (
        not isinstance(evaluation.reason_codes, tuple)
        or len(evaluation.reason_codes) > MAX_PROCESS_REASON_CODES_PER_INVOCATION
        or any(
            not isinstance(value, str)
            or not value
            or "\x00" in value
            or len(value) > MAX_PROCESS_REASON_CODE_LENGTH
            for value in evaluation.reason_codes
        )
        or evaluation.reason_codes != tuple(sorted(set(evaluation.reason_codes)))
    ):
        return "Process reason codes must be a bounded unique ordered tuple."
    is_partial = (
        ProcessControlKind.UNKNOWN in evaluation.control_kinds
        or evaluation.shell_mode is ProcessShellMode.UNKNOWN
        or evaluation.arguments_shape is ProcessArgumentsShape.UNKNOWN
        or evaluation.executable_source is ProcessExecutableSource.UNKNOWN
        or evaluation.executable_resolution is ProcessExecutableResolution.UNKNOWN
    )
    expected_completeness = (
        ProcessExecutionCompleteness.PARTIAL
        if is_partial
        else ProcessExecutionCompleteness.COMPLETE
    )
    if evaluation.completeness is not expected_completeness:
        return "Process invocation completeness does not preserve uncertainty."
    if (
        ProcessControlKind.ARGUMENT in evaluation.control_kinds
        and "target_program_semantics_not_modeled" not in evaluation.reason_codes
    ):
        return "Argument control must retain the target-program limitation."
    if (
        not evaluation.evidence
        and "no_tracked_input_control" not in evaluation.reason_codes
    ):
        return "An invocation without taint evidence must say so explicitly."
    if evaluation.evaluation_id != process_invocation_evaluation_id(evaluation):
        return "Process invocation identity does not match its semantic content."
    return None
