"""Candidate-local wrapper for exact finding assessment identity."""

from ..contracts import ConstraintEvaluation, finding_assessment_id
from .candidate_violation_witness import CandidateViolationWitness


def candidate_finding_assessment_id(
    evaluation: ConstraintEvaluation,
    witness: CandidateViolationWitness,
) -> str:
    """Bind assessment identity to solver provenance and exact witness."""

    return finding_assessment_id(evaluation, witness.witness_id)
