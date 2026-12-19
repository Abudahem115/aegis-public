"""Stable identity derivation for one candidate-violation witness."""

from ..constraints import ConstraintPath
from ..contracts import finding_witness_id
from .candidate_violation_witness import CandidateViolationWitness
from .constants import CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION


def candidate_violation_witness_id(
    witness: CandidateViolationWitness,
    path: ConstraintPath,
) -> str:
    """Bind a witness to the evaluation, formula, and canonical path."""

    return finding_witness_id(
        CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION,
        witness.candidate_id,
        witness.constraint_id,
        witness.evaluation_sha256,
        witness.formula_sha256,
        path.path_id,
        witness.source_sha256,
    )
