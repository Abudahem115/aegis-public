"""Immutable source-bound semantic/domain record for all code assessments."""

from dataclasses import dataclass

from ..contracts import SolverLimits
from ..project_code_execution.project_code_execution_evidence import (
    ProjectCodeExecutionEvidence,
)
from .code_control_assessment import CodeControlAssessment


@dataclass(frozen=True, slots=True)
class ProjectCodeControlEvidence:
    schema_version: str
    semantic_profile: str
    evidence_id: str
    code_evidence: ProjectCodeExecutionEvidence
    solver_limits: SolverLimits
    assessments: tuple[CodeControlAssessment, ...]
    limitations: tuple[str, ...]
