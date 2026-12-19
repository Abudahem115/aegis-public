"""Private native backend; callers must own the source-validated constraint."""

from importlib.metadata import version
from typing import Any, cast

import z3

from ...exceptions import SolverExecutionError, VerifierContractError
from ..contracts import ConstraintEvaluation, ConstraintKind, SolverLimits, SolverResult
from ..project_code_execution.project_code_path_constraint import (
    ProjectCodePathConstraint,
)
from ..project_code_execution.project_code_path_formula_sha256 import (
    project_code_path_formula_sha256,
)
from .z3_ascii_string_literal import z3_ascii_string_literal


def _solve_validated_project_code_path(
    constraint: ProjectCodePathConstraint, limits: SolverLimits
) -> ConstraintEvaluation:
    """Not a validation API or a deserializer; only validated builders call this.

    Public single/batch adapters validate limits and rebuild source-bound facts
    before entering this backend. Nothing imports this through public exports.
    """

    reason: str | None = None
    outcome = SolverResult.UNKNOWN
    if constraint.unsupported_reasons:
        reason = "constraint_not_encoded:" + ",".join(constraint.unsupported_reasons)
    else:
        api = cast(Any, z3)
        try:
            context = api.Context()
            source = api.String(constraint.source_symbol_id, ctx=context)
            expressions: list[Any] = []
            for predicate in constraint.predicates:
                if predicate.kind == "constant":
                    expression = api.BoolVal(predicate.constant_value, ctx=context)
                elif predicate.kind == "source_equals":
                    expression = source == z3_ascii_string_literal(
                        predicate.string_value, context
                    )
                else:
                    raise VerifierContractError(
                        "Unsupported project prefix predicate kind."
                    )
                expressions.append(
                    expression if predicate.expected_value else api.Not(expression)
                )
            solver = api.Solver(ctx=context)
            solver.set(timeout=limits.timeout_ms, rlimit=limits.resource_limit)
            solver.add(
                api.And(*expressions) if expressions else api.BoolVal(True, ctx=context)
            )
            result = solver.check()
            if result == api.sat:
                outcome = SolverResult.SAT
            elif result == api.unsat:
                outcome = SolverResult.UNSAT
            else:
                reason = "solver_returned_unknown"
        except z3.Z3Exception as exc:
            raise SolverExecutionError("Native Z3 prefix evaluation failed.") from exc
    return ConstraintEvaluation(
        constraint.constraint_id,
        ConstraintKind.CANDIDATE_PATH_FEASIBILITY,
        constraint.encoding_profile,
        "z3",
        version("z3-solver"),
        limits.timeout_ms,
        limits.resource_limit,
        outcome,
        project_code_path_formula_sha256(constraint),
        reason,
    )
