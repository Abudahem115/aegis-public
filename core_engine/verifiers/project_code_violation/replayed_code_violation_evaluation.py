"""Replay a decision while allowing a recorded conservative native UNKNOWN."""

from dataclasses import replace

from ...exceptions import VerifierContractError
from ..contracts import ConstraintEvaluation, SolverResult
from ..project_code_control.code_control_contract_shape_matches import (
    code_control_contract_shape_matches,
)


def replayed_code_violation_evaluation(
    recorded: ConstraintEvaluation, replayed: ConstraintEvaluation, unencoded: bool
) -> ConstraintEvaluation:
    if not isinstance(recorded, ConstraintEvaluation):
        raise VerifierContractError("Expected an immutable violation evaluation.")
    expected = replayed
    if recorded.solver_result is SolverResult.UNKNOWN and not unencoded:
        expected = replace(
            replayed,
            solver_result=SolverResult.UNKNOWN,
            reason="solver_returned_unknown",
        )
    if (
        not code_control_contract_shape_matches(recorded, expected)
        or recorded != expected
    ):
        raise VerifierContractError(
            "Recorded violation decision was not reproduced; native UNKNOWN may require retry."
        )
    return recorded
