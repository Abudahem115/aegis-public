"""Interpret owned path facts; do not turn path SAT alone into code control."""

from collections.abc import Callable

from ...exceptions import VerifierContractError
from ..contracts import SolverResult
from ..project_code_execution.code_execution_flow_assessment import (
    CodeExecutionFlowAssessment,
)
from ..project_code_execution.project_code_path_evaluation import (
    ProjectCodePathEvaluation,
)
from .code_control_assessment import CodeControlAssessment
from .code_control_predicates_accept import code_control_predicates_accept
from .code_control_status import CodeControlStatus
from .code_control_syntax_witness import CodeControlSyntaxWitness
from .constants import MAX_CODE_CONTROL_EXCLUSIONS


def derive_code_control_assessment(
    source: CodeExecutionFlowAssessment,
    path: ProjectCodePathEvaluation,
    default_signature: bool,
    witness_builder: Callable[[tuple[str, ...]], CodeControlSyntaxWitness],
) -> CodeControlAssessment:
    status = CodeControlStatus.UNKNOWN
    domain = "unclassified"
    exclusions: tuple[str, ...] = ()
    witness = None
    reasons: tuple[str, ...]
    if path.evaluation.solver_result is SolverResult.UNKNOWN:
        reasons = ("path_feasibility_unknown",)
    elif path.evaluation.solver_result is SolverResult.UNSAT:
        status = CodeControlStatus.TRACE_UNREACHABLE
        domain = "empty_recorded_trace"
        reasons = ("recorded_trace_unsatisfiable_not_project_safe",)
    elif not default_signature:
        reasons = ("default_single_operand_sink_context_not_proven",)
    elif any(
        item.kind == "source_equals" and item.expected_value
        for item in path.constraint.predicates
    ):
        domain = "positive_literal_restriction"
        reasons = ("positive_literal_restriction_not_classified",)
    else:
        domain = "finite_literal_exclusions"
        exclusions = tuple(
            sorted(
                {
                    item.string_value
                    for item in path.constraint.predicates
                    if item.kind == "source_equals" and not item.expected_value
                }
            )
        )
        if len(exclusions) > MAX_CODE_CONTROL_EXCLUSIONS:
            reasons = ("code_control_exclusion_budget_exceeded",)
        else:
            witness = witness_builder(exclusions)
            if not code_control_predicates_accept(
                path.constraint.predicates, witness.text
            ):
                raise VerifierContractError(
                    "Syntax witness contradicts the owned SAT prefix."
                )
            status = CodeControlStatus.SYNTAX_WITNESS
            reasons = ("finite_exclusions_admit_fixed_code_syntax_not_exploit_proof",)
    return CodeControlAssessment(
        source,
        path,
        status,
        domain,
        exclusions,
        default_signature,
        witness,
        reasons,
    )
