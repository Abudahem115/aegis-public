"""Source-bound exhaustive code-control semantics after the public path batch."""

from dataclasses import replace

from ....exceptions import VerifierContractError
from ....parsers import ProjectModule
from ....validation import FileSnapshot
from ...contracts import SolverLimits, SolverResult
from ...project_code_control.code_control_assessment import CodeControlAssessment
from ...project_code_control.constants import (
    PROJECT_CODE_CONTROL_LIMITATIONS,
    PROJECT_CODE_CONTROL_PROFILE,
    PROJECT_CODE_CONTROL_SCHEMA,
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
from ...project_code_execution.project_code_execution_evidence import (
    ProjectCodeExecutionEvidence,
)
from ...project_tracking import ProjectTaintTrackingResult
from ...taint import TaintPolicy
from .build_python_code_control_syntax_witness import (
    build_python_code_control_syntax_witness,
)
from .evaluate_python_project_code_paths import evaluate_python_project_code_paths
from .python_code_control_default_sink_signature import (
    python_code_control_default_sink_signature,
)


def build_python_project_code_control_evidence(
    modules: tuple[tuple[FileSnapshot, ProjectModule], ...],
    tracking: ProjectTaintTrackingResult,
    evidence: ProjectCodeExecutionEvidence,
    requested_policies: tuple[TaintPolicy, ...],
    limits: SolverLimits,
) -> ProjectCodeControlEvidence:
    paths = evaluate_python_project_code_paths(
        modules, tracking, evidence, requested_policies, limits
    )
    if len(paths) != len(evidence.assessments):
        raise VerifierContractError("Code-control path inventory is not exhaustive.")
    snapshots = {module.module_id: snapshot for snapshot, module in modules}
    results: list[CodeControlAssessment] = []
    for source, path in zip(evidence.assessments, paths, strict=True):
        if path.constraint.flow_id != source.flow.flow_id:
            raise VerifierContractError(
                "Code-control path does not own the source assessment."
            )
        default = (
            path.evaluation.solver_result is SolverResult.SAT
            and not path.constraint.unsupported_reasons
            and python_code_control_default_sink_signature(
                snapshots[source.flow.sink_module_id], source
            )
        )
        results.append(
            derive_code_control_assessment(
                source, path, default, build_python_code_control_syntax_witness
            )
        )
    result = ProjectCodeControlEvidence(
        PROJECT_CODE_CONTROL_SCHEMA,
        PROJECT_CODE_CONTROL_PROFILE,
        "",
        evidence,
        limits,
        tuple(results),
        PROJECT_CODE_CONTROL_LIMITATIONS,
    )
    return replace(result, evidence_id=project_code_control_evidence_id(result))
