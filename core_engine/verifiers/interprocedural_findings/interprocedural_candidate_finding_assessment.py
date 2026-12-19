"""Build exact solver assessment provenance for one interprocedural local finding."""

from ..contracts import (
    ConstraintEvaluation,
    FindingAssessment,
    FindingCompleteness,
    FindingVerificationBasis,
    constraint_evaluation_sha256,
)
from .constants import (
    INTERPROCEDURAL_CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION,
    INTERPROCEDURAL_FINDING_ASSESSMENT_SCHEMA_VERSION,
)
from .interprocedural_candidate_finding_assessment_id import (
    interprocedural_candidate_finding_assessment_id,
)
from .interprocedural_candidate_violation_witness import (
    InterproceduralCandidateViolationWitness,
)


def interprocedural_candidate_finding_assessment(
    evaluation: ConstraintEvaluation,
    witness: InterproceduralCandidateViolationWitness,
) -> FindingAssessment:
    """Copy one eligible SAT evaluation without storing a generic result field."""

    return FindingAssessment(
        assessment_schema_version=INTERPROCEDURAL_FINDING_ASSESSMENT_SCHEMA_VERSION,
        assessment_id=interprocedural_candidate_finding_assessment_id(
            evaluation, witness
        ),
        verification_basis=FindingVerificationBasis.BOUNDED_FORMAL_VERIFICATION,
        completeness=FindingCompleteness.COMPLETE_FOR_MODELED_SCOPE,
        constraint_id=evaluation.constraint_id,
        formula_sha256=evaluation.formula_sha256,
        evaluation_sha256=constraint_evaluation_sha256(evaluation),
        witness_id=witness.witness_id,
        witness_schema_version=INTERPROCEDURAL_CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION,
        solver_name=evaluation.solver_name,
        solver_version=evaluation.solver_version,
        solver_timeout_ms=evaluation.solver_timeout_ms,
        solver_resource_limit=evaluation.solver_resource_limit,
    )
