"""Validate recorded decisions without pretending native UNKNOWN is reproducible."""

from dataclasses import replace

from ...exceptions import VerifierContractError
from ..contracts import ConstraintEvaluation, SolverResult
from .code_control_contract_shape_matches import code_control_contract_shape_matches


def replayed_code_path_evaluation(
    recorded: ConstraintEvaluation,
    replayed: ConstraintEvaluation,
    unsupported: bool,
) -> ConstraintEvaluation:
    if not isinstance(recorded, ConstraintEvaluation):
        raise VerifierContractError("Expected a recorded path constraint evaluation.")
    if recorded.solver_result is SolverResult.UNKNOWN and not unsupported:
        expected = replace(
            replayed,
            solver_result=SolverResult.UNKNOWN,
            reason="solver_returned_unknown",
        )
    else:
        expected = replayed
    if (
        not code_control_contract_shape_matches(recorded, expected)
        or recorded != expected
    ):
        raise VerifierContractError(
            "Recorded path decision was not reproduced; native UNKNOWN may require retry."
        )
    return recorded
