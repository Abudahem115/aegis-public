"""General trust boundary for one bounded interprocedural candidate-path solver call."""

from ...exceptions import (
    AEGisBaseException,
    SolverExecutionError,
    VerifierContractError,
)
from ..cfg import ModuleCFG, validate_module_cfg
from ..contracts import ConstraintEvaluation, SolverLimits
from ..data_flow import ModuleDataFlow, validate_module_data_flow
from ..interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
)
from ..solver import solver_limits_contract_error
from .interprocedural_candidate_path_constraint import (
    InterproceduralCandidatePathConstraint,
)
from .interprocedural_constraint_solver_backend import (
    InterproceduralConstraintSolverBackend,
)
from .interprocedural_path_constraint_evaluation_contract_error import (
    interprocedural_path_constraint_evaluation_contract_error,
)
from .validate_interprocedural_candidate_path_constraint import (
    validate_interprocedural_candidate_path_constraint,
)


def solve_interprocedural_candidate_path_constraint(
    constraint: InterproceduralCandidatePathConstraint,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    result: InterproceduralRuleResult,
    candidate: InterproceduralRuleCandidate,
    limits: SolverLimits,
    backend: InterproceduralConstraintSolverBackend,
) -> ConstraintEvaluation:
    """Revalidate formula provenance, invoke a bounded backend, and copy output."""

    validate_module_cfg(graph)
    validate_module_data_flow(data_flow, graph)
    validate_interprocedural_candidate_path_constraint(
        constraint,
        graph,
        data_flow,
        result,
        candidate,
    )
    limits_error = solver_limits_contract_error(limits)
    if limits_error is not None:
        raise VerifierContractError("Solver limits are invalid.", limits_error)
    if not isinstance(backend, InterproceduralConstraintSolverBackend) and not (
        isinstance(getattr(backend, "name", None), str)
        and isinstance(getattr(backend, "version", None), str)
        and callable(getattr(backend, "solve", None))
    ):
        raise VerifierContractError(
            "Solver backend does not implement the required contract."
        )
    try:
        solver_name = backend.name
        solver_version = backend.version
    except Exception as error:
        raise VerifierContractError(
            "Solver backend identity could not be read.",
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
        raise VerifierContractError("Solver backend identity is malformed.")
    try:
        evaluation = backend.solve(constraint, limits)
    except AEGisBaseException:
        raise
    except Exception as error:
        raise SolverExecutionError(
            "Constraint solver failed unexpectedly.",
            f"{type(error).__name__}: {error}",
        ) from error
    evaluation_error = interprocedural_path_constraint_evaluation_contract_error(
        evaluation,
        constraint,
        limits,
        solver_name,
        solver_version,
    )
    if evaluation_error is not None:
        raise VerifierContractError(
            "Constraint solver returned an invalid evaluation.",
            evaluation_error,
        )
    return evaluation
