"""Exhaustive development evidence; zero findings does not establish safety."""

from dataclasses import dataclass

from ..interprocedural_multihop import MultiHopCompleteness
from ..project_code_control import ProjectCodeControlEvidence
from .code_violation_policy import CodeViolationPolicy
from .project_code_finding import ProjectCodeFinding
from .project_code_violation_record import ProjectCodeViolationRecord


@dataclass(frozen=True, slots=True)
class ProjectCodeVerificationResult:
    schema_version: str
    result_id: str
    policy: CodeViolationPolicy
    source_control_evidence: ProjectCodeControlEvidence
    records: tuple[ProjectCodeViolationRecord, ...]
    findings: tuple[ProjectCodeFinding, ...]
    completeness: MultiHopCompleteness
    assumptions: tuple[str, ...]
    limitations: tuple[str, ...]
