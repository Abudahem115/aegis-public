"""Canonical identity payload for one ConstraintEvaluation.

Every field of the evaluation is included. A digest built from a subset
would let the solver, its version, or the formula itself be swapped while
the enclosing result_id still verified -- which is exactly the property an
identity is supposed to rule out.
"""

from typing import Any

from ..contracts import ConstraintEvaluation


def constraint_evaluation_identity_payload(
    evaluation: ConstraintEvaluation,
) -> dict[str, Any]:
    """Return every field that makes this evaluation what it is."""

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
        "reason": evaluation.reason,
    }
