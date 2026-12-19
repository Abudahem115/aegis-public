"""Immutable exhaustive argument/identity assessments for one pinned policy."""

from dataclasses import dataclass

from ..interprocedural_multihop import MultiHopCompleteness, MultiHopIntrinsicReason
from ..neutralization import CodeExecutionContext
from ..taint import TaintPolicy
from .code_execution_flow_assessment import CodeExecutionFlowAssessment


@dataclass(frozen=True, slots=True)
class ProjectCodeExecutionEvidence:
    """No Finding, solver outcome, or project execution status is introduced."""

    schema_version: str
    evidence_id: str
    tracking_result_id: str
    policy: TaintPolicy
    context: CodeExecutionContext
    completeness: MultiHopCompleteness
    intrinsic_uncertainty_reasons: tuple[MultiHopIntrinsicReason, ...]
    semantic_uncertainty_reasons: tuple[str, ...]
    assessments: tuple[CodeExecutionFlowAssessment, ...]
    limitations: tuple[str, ...]
