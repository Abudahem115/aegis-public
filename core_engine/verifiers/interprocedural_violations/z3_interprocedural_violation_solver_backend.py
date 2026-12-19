"""Bounded Z3 adapter for composed interprocedural candidate-violation constraints."""

from importlib.metadata import version
from typing import Any, cast

import z3

from ..constraints import PathPredicateKind
from ..contracts import ConstraintEvaluation, SolverLimits, SolverResult
from .interprocedural_candidate_violation_constraint import (
    InterproceduralCandidateViolationConstraint,
)
from .interprocedural_candidate_violation_constraint_formula_sha256 import (
    interprocedural_candidate_violation_constraint_formula_sha256,
)


class Z3InterproceduralViolationSolverBackend:
    """Translate only reviewed composition IR and return copied values."""

    name = "z3"
    version = version("z3-solver")

    def solve(
        self,
        constraint: InterproceduralCandidateViolationConstraint,
        limits: SolverLimits,
    ) -> ConstraintEvaluation:
        """Evaluate path-feasible AND violation-predicate under hard limits."""

        z3_api = cast(Any, z3)
        formula_sha256 = interprocedural_candidate_violation_constraint_formula_sha256(
            constraint
        )
        if constraint.unsupported_reasons:
            return ConstraintEvaluation(
                constraint_id=constraint.constraint_id,
                constraint_kind=constraint.constraint_kind,
                encoding_profile=constraint.encoding_profile,
                solver_name=self.name,
                solver_version=self.version,
                solver_timeout_ms=limits.timeout_ms,
                solver_resource_limit=limits.resource_limit,
                solver_result=SolverResult.UNKNOWN,
                formula_sha256=formula_sha256,
                reason="constraint_not_encoded:"
                + ",".join(constraint.unsupported_reasons),
            )
        path_constraint = constraint.path_constraint
        expressions: dict[str, Any] = {}
        for predicate in path_constraint.predicates:
            if predicate.kind is PathPredicateKind.BOOLEAN_CONSTANT:
                expressions[predicate.predicate_id] = z3_api.BoolVal(
                    predicate.constant_value
                )
            else:
                expressions[predicate.predicate_id] = z3_api.Bool(
                    predicate.predicate_id
                )
        path_expressions: list[Any] = []
        for path in path_constraint.paths:
            literals: list[Any] = []
            for literal in path.literals:
                expression = expressions[literal.predicate_id]
                literals.append(
                    expression if literal.expected_value else z3_api.Not(expression)
                )
            path_expressions.append(
                z3_api.And(*literals) if literals else z3_api.BoolVal(True)
            )
        path_formula = z3_api.Or(*path_expressions)
        formula = z3_api.And(
            path_formula,
            z3_api.BoolVal(constraint.violation_predicate_value),
        )
        solver = z3_api.Solver()
        solver.set(timeout=limits.timeout_ms, rlimit=limits.resource_limit)
        solver.add(formula)
        native_result = solver.check()
        if native_result == z3_api.sat:
            result = SolverResult.SAT
            reason = None
        elif native_result == z3_api.unsat:
            result = SolverResult.UNSAT
            reason = None
        else:
            result = SolverResult.UNKNOWN
            native_reason = solver.reason_unknown().lower()
            reason = (
                "solver_resource_or_timeout"
                if any(
                    marker in native_reason
                    for marker in ("timeout", "canceled", "resource")
                )
                else "solver_returned_unknown"
            )
        return ConstraintEvaluation(
            constraint_id=constraint.constraint_id,
            constraint_kind=constraint.constraint_kind,
            encoding_profile=constraint.encoding_profile,
            solver_name=self.name,
            solver_version=self.version,
            solver_timeout_ms=limits.timeout_ms,
            solver_resource_limit=limits.resource_limit,
            solver_result=result,
            formula_sha256=formula_sha256,
            reason=reason,
        )
