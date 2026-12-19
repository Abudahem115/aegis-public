"""Retain full original M12 module uncertainty, not just matched invocations."""

from ..process_execution import (
    ModuleProcessExecution,
    ProcessExecutionCompleteness,
    ProcessPlatformProfile,
    module_process_execution_id,
    process_invocation_evaluation_contract_error,
)
from ..process_execution.limits import MAX_PROCESS_INVOCATIONS_PER_MODULE
from ..process_execution.process_execution_context_sha256 import (
    process_execution_context_sha256,
)
from ..project_tracking import PolicyTaintTrackingResult
from .project_process_execution_evidence import ProjectProcessExecutionEvidence


def project_process_module_inventory_contract_error(
    result: ProjectProcessExecutionEvidence,
    selected: PolicyTaintTrackingResult,
) -> str | None:
    """Structural retention only; the Python acceptance API replays every module."""

    values = result.process_modules
    expected_ids = tuple(
        sorted({flow.sink_module_id for flow in selected.terminal_flows})
    )
    if (
        type(values) is not tuple
        or len(values) != len(expected_ids)
        or any(type(value) is not ModuleProcessExecution for value in values)
        or tuple(value.module_id for value in values) != expected_ids
    ):
        return (
            "Process module inventory must exactly retain the ordered terminal owners."
        )
    hashes = {
        item.module_id: item.source_sha256 for item in result.tracking_result.modules
    }
    for value in values:
        if (
            value.source_sha256 != hashes.get(value.module_id)
            or value.context_sha256 != process_execution_context_sha256(result.context)
            or type(value.platform_profile) is not ProcessPlatformProfile
            or value.platform_profile is not result.context.platform_profile
            or type(value.completeness) is not ProcessExecutionCompleteness
            or type(value.invocations) is not tuple
            or len(value.invocations) > MAX_PROCESS_INVOCATIONS_PER_MODULE
            or type(value.uncertainties) is not tuple
            or type(value.limitations) is not tuple
        ):
            return (
                "Process module source, context or uncertainty inventory is malformed."
            )
        for invocation in value.invocations:
            error = process_invocation_evaluation_contract_error(invocation)
            if error is not None:
                return error
        try:
            if value.result_id != module_process_execution_id(value):
                return "Process module identity does not match its retained content."
        except (AttributeError, TypeError, ValueError, RecursionError):
            return "Process module content is malformed."
    return None
