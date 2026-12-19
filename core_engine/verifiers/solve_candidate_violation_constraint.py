"""General trust boundary for one bounded candidate-violation solver call."""

from ..exceptions import (
    AEGisBaseException,
    SolverExecutionError,
    VerifierContractError,
)
from ..parsers import ProjectModule
from .cfg import ModuleCFG
from .contracts import (
    ConstraintEvaluation,
    ViolationConstraintSolverBackend,
)
from .data_flow import ModuleDataFlow
from .neutralization import CandidateAnalysisContext
from .rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from .solver import (
    SolverLimits,
    solver_limits_contract_error,
)
from .solver.violation_constraint_evaluation_contract_error import (
    violation_constraint_evaluation_contract_error,
)
from .taint import ModuleTaint
from .violations import (
    CandidateViolationConstraint,
    validate_candidate_violation_constraint,
)


def solve_candidate_violation_constraint(
    constraint: CandidateViolationConstraint,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: CandidateAnalysisContext,
    limits: SolverLimits,
    backend: ViolationConstraintSolverBackend,
) -> ConstraintEvaluation:
    """Revalidate composition, call a bounded backend, and copy output."""

    validate_candidate_violation_constraint(
        constraint,
        module,
        graph,
        data_flow,
        module_taint,
        rule,
        rule_result,
        candidate,
        context,
    )
    limits_error = solver_limits_contract_error(limits)
    if limits_error is not None:
        raise VerifierContractError("Solver limits are invalid.", limits_error)
    if not isinstance(backend, ViolationConstraintSolverBackend) and not (
        isinstance(getattr(backend, "name", None), str)
        and isinstance(getattr(backend, "version", None), str)
        and callable(getattr(backend, "solve", None))
    ):
        raise VerifierContractError(
            "Violation solver backend does not implement the required contract."
        )
    try:
        solver_name = backend.name
        solver_version = backend.version
    except Exception as error:
        raise VerifierContractError(
            "Violation solver backend identity could not be read.",
            f"{type(error).__name__}: {error}",
        ) from error
    if (
        not isinstance(solver_name, str)
        or not solver_name
        or "\x00" in solver_name
        or not isinstance(solver_version, str)
        or not solver_version
        or "\x00" in solver_version
    ):
        raise VerifierContractError("Violation solver backend identity is malformed.")
    try:
        evaluation = backend.solve(constraint, limits)
    except AEGisBaseException:
        raise
    except Exception as error:
        raise SolverExecutionError(
            "Violation constraint solver failed unexpectedly.",
            f"{type(error).__name__}: {error}",
        ) from error
    evaluation_error = violation_constraint_evaluation_contract_error(
        evaluation,
        constraint,
        limits,
        solver_name,
        solver_version,
    )
    if evaluation_error is not None:
        raise VerifierContractError(
            "Violation solver returned an invalid evaluation.",
            evaluation_error,
        )
    return evaluation
