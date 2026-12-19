"""General trust boundary for one bounded interprocedural violation solver call."""

from ...exceptions import (
    AEGisBaseException,
    SolverExecutionError,
    VerifierContractError,
)
from ...parsers import ProjectModule
from ..cfg import ModuleCFG
from ..contracts import ConstraintEvaluation, SolverLimits, solver_limits_contract_error
from ..data_flow import ModuleDataFlow
from ..interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
)
from ..neutralization import CommandExecutionContext
from .interprocedural_candidate_violation_constraint import (
    InterproceduralCandidateViolationConstraint,
)
from .interprocedural_violation_constraint_evaluation_contract_error import (
    interprocedural_violation_constraint_evaluation_contract_error,
)
from .interprocedural_violation_constraint_solver_backend import (
    InterproceduralViolationConstraintSolverBackend,
)
from .validate_interprocedural_candidate_violation_constraint import (
    validate_interprocedural_candidate_violation_constraint,
)


def solve_interprocedural_candidate_violation_constraint(
    constraint: InterproceduralCandidateViolationConstraint,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    result: InterproceduralRuleResult,
    candidate: InterproceduralRuleCandidate,
    context: CommandExecutionContext,
    limits: SolverLimits,
    backend: InterproceduralViolationConstraintSolverBackend,
) -> ConstraintEvaluation:
    """Revalidate composition, call a bounded backend, and copy output."""

    validate_interprocedural_candidate_violation_constraint(
        constraint,
        module,
        graph,
        data_flow,
        result,
        candidate,
        context,
    )
    limits_error = solver_limits_contract_error(limits)
    if limits_error is not None:
        raise VerifierContractError("Solver limits are invalid.", limits_error)
    if not isinstance(
        backend, InterproceduralViolationConstraintSolverBackend
    ) and not (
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
    evaluation_error = interprocedural_violation_constraint_evaluation_contract_error(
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
