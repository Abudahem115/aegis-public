"""Stable identity derivation for one interprocedural candidate-violation constraint."""

import hashlib
import json

from ..contracts import SolverResult
from ..interprocedural_constraints import (
    interprocedural_candidate_path_constraint_formula_sha256,
)
from ..neutralization import NeutralizationOutcome
from .constants import INTERPROCEDURAL_VIOLATION_ENCODING_PROFILE
from .interprocedural_candidate_violation_constraint import (
    InterproceduralCandidateViolationConstraint,
)


def interprocedural_candidate_violation_constraint_id(
    constraint: InterproceduralCandidateViolationConstraint,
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
            "path_formula_sha256": (
                interprocedural_candidate_path_constraint_formula_sha256(
                    constraint.path_constraint
                )
            ),
            "path_solver_result": (
                constraint.path_evaluation.solver_result.value
                if isinstance(constraint.path_evaluation.solver_result, SolverResult)
                else None
            ),
            "profile": INTERPROCEDURAL_VIOLATION_ENCODING_PROFILE,
            "rule_id": constraint.rule_id,
            "rule_version": constraint.rule_version,
            "source_sha256": constraint.source_sha256,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"interprocedural-violation:{hashlib.sha256(payload).hexdigest()}"
