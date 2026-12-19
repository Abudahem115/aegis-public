"""Immutable solver assessment provenance for one local finding."""

from dataclasses import dataclass

from .finding_completeness import FindingCompleteness
from .finding_verification_basis import FindingVerificationBasis


@dataclass(frozen=True, slots=True)
class FindingAssessment:
    """Bind one SAT evaluation and witness to exact solver provenance."""

    assessment_schema_version: str
    assessment_id: str
    verification_basis: FindingVerificationBasis
    completeness: FindingCompleteness
    constraint_id: str
    formula_sha256: str
    evaluation_sha256: str
    witness_id: str
    witness_schema_version: str
    solver_name: str
    solver_version: str
    solver_timeout_ms: int
    solver_resource_limit: int
