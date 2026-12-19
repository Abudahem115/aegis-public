"""Build exact solver assessment provenance for one local finding."""

from ..contracts import (
    ConstraintEvaluation,
    FindingAssessment,
    FindingCompleteness,
    FindingVerificationBasis,
)
from .candidate_finding_assessment_id import candidate_finding_assessment_id
from .candidate_violation_evaluation_sha256 import (
    candidate_violation_evaluation_sha256,
)
from .candidate_violation_witness import CandidateViolationWitness
from .constants import (
    CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION,
    FINDING_ASSESSMENT_SCHEMA_VERSION,
)


def candidate_finding_assessment(
    evaluation: ConstraintEvaluation,
    witness: CandidateViolationWitness,
) -> FindingAssessment:
    """Copy one eligible SAT evaluation without storing a generic result field."""

    return FindingAssessment(
        assessment_schema_version=FINDING_ASSESSMENT_SCHEMA_VERSION,
        assessment_id=candidate_finding_assessment_id(evaluation, witness),
        verification_basis=FindingVerificationBasis.BOUNDED_FORMAL_VERIFICATION,
        completeness=FindingCompleteness.COMPLETE_FOR_MODELED_SCOPE,
        constraint_id=evaluation.constraint_id,
        formula_sha256=evaluation.formula_sha256,
        evaluation_sha256=candidate_violation_evaluation_sha256(evaluation),
        witness_id=witness.witness_id,
        witness_schema_version=CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION,
        solver_name=evaluation.solver_name,
        solver_version=evaluation.solver_version,
        solver_timeout_ms=evaluation.solver_timeout_ms,
        solver_resource_limit=evaluation.solver_resource_limit,
    )
