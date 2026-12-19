"""Keep upstream uncertainty when a terminal process inventory is empty."""

from ..interprocedural_multihop import MultiHopCompleteness
from ..process_execution import ModuleProcessExecution, ProcessExecutionCompleteness
from ..project_tracking import PolicyTaintTrackingResult
from .process_flow_assessment import ProcessFlowAssessment
from .process_flow_status import ProcessFlowStatus


def project_process_execution_completeness(
    selected: PolicyTaintTrackingResult,
    assessments: tuple[ProcessFlowAssessment, ...],
    process_modules: tuple[ModuleProcessExecution, ...],
) -> MultiHopCompleteness:
    """Completeness describes retained evidence, never whole-family coverage."""

    if (
        any(
            item.completeness is ProcessExecutionCompleteness.PARTIAL
            for item in process_modules
        )
        or selected.multi_hop.completeness is MultiHopCompleteness.PARTIAL
        or any(
            item.status is ProcessFlowStatus.UNKNOWN
            or item.flow.completeness is MultiHopCompleteness.PARTIAL
            or item.process_invocation is None
            or item.process_invocation.completeness
            is ProcessExecutionCompleteness.PARTIAL
            for item in assessments
        )
    ):
        return MultiHopCompleteness.PARTIAL
    return MultiHopCompleteness.COMPLETE
