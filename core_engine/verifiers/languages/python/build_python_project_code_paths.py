"""Build exhaustive bounded path constraints only from replay-validated evidence."""

from ....exceptions import VerifierResourceLimitError
from ....parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    link_project_modules,
)
from ....parsers.languages.python import PythonLanguagePlugin
from ....validation import FileSnapshot
from ...build_project_interprocedural_flow import build_project_interprocedural_flow
from ...interprocedural import InterproceduralModuleInput
from ...project_code_execution.project_code_execution_evidence import (
    ProjectCodeExecutionEvidence,
)
from ...project_code_execution.project_code_path_constants import (
    MAX_PROJECT_CODE_PATH_ASSESSMENTS,
)
from ...project_code_execution.project_code_path_constraint import (
    ProjectCodePathConstraint,
)
from ...project_tracking import ProjectTaintTrackingResult
from ...taint import TaintPolicy
from .python_interprocedural_flow_plugin import PythonInterproceduralFlowPlugin
from .python_project_code_prefix_encoder import PythonProjectCodePrefixEncoder
from .validate_python_project_code_execution_evidence import (
    validate_python_project_code_execution_evidence,
)


def build_python_project_code_paths(
    modules: tuple[tuple[FileSnapshot, ProjectModule], ...],
    tracking: ProjectTaintTrackingResult,
    evidence: ProjectCodeExecutionEvidence,
    requested_policies: tuple[TaintPolicy, ...],
) -> tuple[ProjectCodePathConstraint, ...]:
    validate_python_project_code_execution_evidence(
        evidence, modules, tracking, requested_policies
    )
    if len(evidence.assessments) > MAX_PROJECT_CODE_PATH_ASSESSMENTS:
        raise VerifierResourceLimitError(
            "Project code-prefix assessment budget exceeded."
        )
    inputs = tuple(InterproceduralModuleInput(*pair) for pair in modules)
    graph = link_project_modules(
        tuple(item.module for item in inputs),
        LanguageId.PYTHON,
        create_language_registry((PythonLanguagePlugin(),)),
    )
    mapping = build_project_interprocedural_flow(
        inputs, graph, LanguageId.PYTHON, PythonInterproceduralFlowPlugin()
    )
    return tuple(
        PythonProjectCodePrefixEncoder(
            modules, mapping, assessment, evidence.evidence_id
        ).build()
        for assessment in evidence.assessments
    )
