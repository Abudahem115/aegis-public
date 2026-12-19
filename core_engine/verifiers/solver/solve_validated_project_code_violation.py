"""Private bounded Z3 evaluation of a source-owned conditional policy question."""

from importlib.metadata import version
from typing import Any, cast

import z3

from ...exceptions import SolverExecutionError, VerifierContractError
from ..contracts import ConstraintEvaluation, ConstraintKind, SolverLimits, SolverResult
from ..project_code_violation.code_violation_proof_basis import CodeViolationProofBasis
from ..project_code_violation.project_code_violation_constraint import (
    ProjectCodeViolationConstraint,
)
from ..project_code_violation.project_code_violation_formula_sha256 import (
    project_code_violation_formula_sha256,
)
from .z3_ascii_string_literal import z3_ascii_string_literal


def _solve_validated_project_code_violation(
    constraint: ProjectCodeViolationConstraint, limits: SolverLimits
) -> ConstraintEvaluation:
    """Only source-validating adapters may supply a constraint to this backend.

    A witness conjunction asks whether the exact parsed call-syntax witness can
    satisfy all source guards under the explicit prohibition. The prefix-only
    basis refutes a necessary condition and may establish UNSAT only. It never
    proves a violation by observing a SAT prefix.
    """
    reason: str | None = None
    outcome = SolverResult.UNKNOWN
    if constraint.proof_basis is CodeViolationProofBasis.UNENCODED:
        reason = "violation_not_encoded:" + ",".join(constraint.unsupported_reasons)
    else:
        api = cast(Any, z3)
        try:
            context = api.Context()
            source = api.String(constraint.source_path.source_symbol_id, ctx=context)
            expressions: list[Any] = []
            for predicate in constraint.source_path.predicates:
                if predicate.kind == "constant":
                    expression = api.BoolVal(predicate.constant_value, ctx=context)
                elif predicate.kind == "source_equals":
                    expression = source == z3_ascii_string_literal(
                        predicate.string_value, context
                    )
                else:
                    raise VerifierContractError(
                        "Unsupported violation prefix predicate."
                    )
                expressions.append(
                    expression if predicate.expected_value else api.Not(expression)
                )
            if constraint.proof_basis is CodeViolationProofBasis.WITNESS_CONJUNCTION:
                if constraint.witness is None:
                    raise VerifierContractError(
                        "Violation conjunction lacks its witness."
                    )
                expressions.append(
                    source == z3_ascii_string_literal(constraint.witness.text, context)
                )
            elif (
                constraint.proof_basis
                is not CodeViolationProofBasis.NECESSARY_PREFIX_REFUTATION
            ):
                raise VerifierContractError("Unknown violation proof basis.")
            solver = api.Solver(ctx=context)
            solver.set(timeout=limits.timeout_ms, rlimit=limits.resource_limit)
            solver.add(
                api.And(*expressions) if expressions else api.BoolVal(True, ctx=context)
            )
            result = solver.check()
            if result == api.sat:
                if (
                    constraint.proof_basis
                    is CodeViolationProofBasis.NECESSARY_PREFIX_REFUTATION
                ):
                    raise VerifierContractError(
                        "A necessary prefix refutation did not reproduce; SAT is not a violation."
                    )
                outcome = SolverResult.SAT
            elif result == api.unsat:
                outcome = SolverResult.UNSAT
            else:
                reason = "solver_returned_unknown"
        except z3.Z3Exception as exc:
            raise SolverExecutionError(
                "Native Z3 code-policy evaluation failed."
            ) from exc
    return ConstraintEvaluation(
        constraint.constraint_id,
        ConstraintKind.CANDIDATE_RULE_VIOLATION,
        constraint.encoding_profile,
        "z3",
        version("z3-solver"),
        limits.timeout_ms,
        limits.resource_limit,
        outcome,
        project_code_violation_formula_sha256(constraint),
        reason,
    )
