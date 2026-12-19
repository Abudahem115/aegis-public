"""A new violation question; never an alias of a path-feasibility result."""

from dataclasses import dataclass

from ..project_code_control.code_control_syntax_witness import CodeControlSyntaxWitness
from ..project_code_execution.project_code_path_constraint import (
    ProjectCodePathConstraint,
)
from .code_violation_policy import CodeViolationPolicy
from .code_violation_proof_basis import CodeViolationProofBasis


@dataclass(frozen=True, slots=True)
class ProjectCodeViolationConstraint:
    schema_version: str
    encoding_profile: str
    constraint_id: str
    control_evidence_id: str
    flow_id: str
    policy: CodeViolationPolicy
    proof_basis: CodeViolationProofBasis
    source_path: ProjectCodePathConstraint
    witness: CodeControlSyntaxWitness | None
    unsupported_reasons: tuple[str, ...]
    assumptions: tuple[str, ...]
    limitations: tuple[str, ...]
