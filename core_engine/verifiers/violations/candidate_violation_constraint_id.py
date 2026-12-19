"""Stable identity derivation for one candidate-violation constraint."""

import hashlib
import json

from ..constraints import candidate_path_constraint_formula_sha256
from ..contracts import SolverResult
from ..neutralization import NeutralizationOutcome
from .candidate_violation_constraint import CandidateViolationConstraint
from .constants import CANDIDATE_VIOLATION_ENCODING_PROFILE


def candidate_violation_constraint_id(
    constraint: CandidateViolationConstraint,
) -> str:
    """Bind identity to both upstream analyses and the composition profile."""

    payload = json.dumps(
        {
            "candidate_id": constraint.candidate_id,
            "function_definition_id": constraint.function_definition_id,
            "module_id": constraint.module_id,
            "neutralization_evaluation_id": (
                constraint.neutralization_evaluation.evaluation_id
            ),
            "neutralization_outcome": (
                constraint.neutralization_evaluation.outcome.value
                if isinstance(
                    constraint.neutralization_evaluation.outcome,
                    NeutralizationOutcome,
                )
                else None
            ),
            "path_constraint_id": constraint.path_constraint.constraint_id,
            "path_formula_sha256": candidate_path_constraint_formula_sha256(
                constraint.path_constraint
            ),
            "path_solver_result": (
                constraint.path_evaluation.solver_result.value
                if isinstance(constraint.path_evaluation.solver_result, SolverResult)
                else None
            ),
            "profile": CANDIDATE_VIOLATION_ENCODING_PROFILE,
            "rule_id": constraint.rule_id,
            "rule_version": constraint.rule_version,
            "source_sha256": constraint.source_sha256,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"violation:{hashlib.sha256(payload).hexdigest()}"
