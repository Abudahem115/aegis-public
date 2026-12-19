"""Serialize one ConstraintEvaluation: the exact solver decision, allow-listed."""

from typing import Any

from core_engine.verifiers.contracts import ConstraintEvaluation

from .bounded_evidence_text import bounded_evidence_text


def constraint_evaluation_evidence(evaluation: ConstraintEvaluation) -> dict[str, Any]:
    """Return the solver outcome and its identity, never the formula itself."""

    return {
        "constraint_id": evaluation.constraint_id,
        "constraint_kind": evaluation.constraint_kind.value,
        "encoding_profile": evaluation.encoding_profile,
        "solver_name": evaluation.solver_name,
        "solver_version": evaluation.solver_version,
        "solver_timeout_ms": evaluation.solver_timeout_ms,
        "solver_resource_limit": evaluation.solver_resource_limit,
        "solver_result": evaluation.solver_result.value,
        "formula_sha256": evaluation.formula_sha256,
        "reason": (
            None
            if evaluation.reason is None
            else bounded_evidence_text(evaluation.reason)
        ),
    }
