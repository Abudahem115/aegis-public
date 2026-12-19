"""Immutable exhaustive process-context evidence for one tracked policy."""

from dataclasses import dataclass

from ..interprocedural_multihop import MultiHopCompleteness
from ..process_execution import ModuleProcessExecution, ProcessExecutionContext
from ..project_tracking import ProjectTaintTrackingResult
from ..taint import TaintPolicy
from .process_flow_assessment import ProcessFlowAssessment


@dataclass(frozen=True, slots=True)
class ProjectProcessExecutionEvidence:
    """Retain complete upstream identity; no field is a safety verdict."""

    schema_version: str
    result_id: str
    tracking_result: ProjectTaintTrackingResult
    context: ProcessExecutionContext
    policy: TaintPolicy
    assessments: tuple[ProcessFlowAssessment, ...]
    process_modules: tuple[ModuleProcessExecution, ...]
    completeness: MultiHopCompleteness
    limitations: tuple[str, ...]
