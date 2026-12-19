"""Interprocedural candidate-local wrapper for exact finding assessment identity."""

from ..contracts import ConstraintEvaluation, finding_assessment_id
from .interprocedural_candidate_violation_witness import (
    InterproceduralCandidateViolationWitness,
)


def interprocedural_candidate_finding_assessment_id(
    evaluation: ConstraintEvaluation,
    witness: InterproceduralCandidateViolationWitness,
) -> str:
    """Bind assessment identity to solver provenance and exact witness."""

    return finding_assessment_id(evaluation, witness.witness_id)
