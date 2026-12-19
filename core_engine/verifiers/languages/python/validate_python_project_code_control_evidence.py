"""Replay source semantics and decisions; do not authenticate historical runs."""

from dataclasses import replace

from ....exceptions import VerifierContractError
from ....parsers import ProjectModule
from ....validation import FileSnapshot
from ...contracts import SolverLimits, SolverResult
from ...project_code_control.code_control_assessment import CodeControlAssessment
from ...project_code_control.code_control_contract_shape_matches import (
    code_control_contract_shape_matches,
)
from ...project_code_control.derive_code_control_assessment import (
    derive_code_control_assessment,
)
from ...project_code_control.project_code_control_evidence import (
    ProjectCodeControlEvidence,
)
from ...project_code_control.project_code_control_evidence_id import (
    project_code_control_evidence_id,
)
from ...project_code_control.replayed_code_path_evaluation import (
    replayed_code_path_evaluation,
)
from ...project_code_execution.project_code_execution_evidence import (
    ProjectCodeExecutionEvidence,
)
from ...project_code_execution.project_code_path_evaluation import (
    ProjectCodePathEvaluation,
)
from ...project_tracking import ProjectTaintTrackingResult
from ...taint import TaintPolicy
from .build_python_code_control_syntax_witness import (
    build_python_code_control_syntax_witness,
)
from .build_python_project_code_control_evidence import (
    build_python_project_code_control_evidence,
)


def validate_python_project_code_control_evidence(
    value: ProjectCodeControlEvidence,
    modules: tuple[tuple[FileSnapshot, ProjectModule], ...],
    tracking: ProjectTaintTrackingResult,
    evidence: ProjectCodeExecutionEvidence,
    requested_policies: tuple[TaintPolicy, ...],
    limits: SolverLimits,
) -> None:
    if not isinstance(value, ProjectCodeControlEvidence) or not isinstance(
        value.assessments, tuple
    ):
        raise VerifierContractError("Expected immutable project code-control evidence.")
    rebuilt = build_python_project_code_control_evidence(
        modules, tracking, evidence, requested_policies, limits
    )
    if len(value.assessments) != len(rebuilt.assessments):
        raise VerifierContractError(
            "Code-control assessment inventory is not exhaustive."
        )
    expected_assessments: list[CodeControlAssessment] = []
    for actual, reference in zip(value.assessments, rebuilt.assessments, strict=True):
        if not isinstance(actual, CodeControlAssessment) or not isinstance(
            actual.path, ProjectCodePathEvaluation
        ):
            raise VerifierContractError("Expected an owned code-control assessment.")
        if (
            not code_control_contract_shape_matches(
                actual.path.constraint, reference.path.constraint
            )
            or actual.path.constraint != reference.path.constraint
        ):
            raise VerifierContractError(
                "Recorded code-control path differs from source replay."
            )
        evaluation = replayed_code_path_evaluation(
            actual.path.evaluation,
            reference.path.evaluation,
            bool(reference.path.constraint.unsupported_reasons),
        )
        path = replace(reference.path, evaluation=evaluation)
        expected_assessments.append(
            derive_code_control_assessment(
                reference.source_assessment,
                path,
                reference.default_sink_signature
                if evaluation.solver_result is SolverResult.SAT
                else False,
                build_python_code_control_syntax_witness,
            )
        )
    expected = replace(rebuilt, assessments=tuple(expected_assessments), evidence_id="")
    expected = replace(expected, evidence_id=project_code_control_evidence_id(expected))
    if not code_control_contract_shape_matches(value, expected) or value != expected:
        raise VerifierContractError(
            "Code-control evidence disagrees with source-bound semantic replay."
        )
