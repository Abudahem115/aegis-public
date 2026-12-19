"""Rebuild and source-replay the conditional Python project-code result."""

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import LanguageId
from core_engine.verifiers.contracts import SolverLimits
from core_engine.verifiers.languages.python.build_python_project_code_execution_evidence import (
    build_python_project_code_execution_evidence,
)
from core_engine.verifiers.languages.python.build_python_project_code_verification import (
    build_python_project_code_verification,
)
from core_engine.verifiers.languages.python.track_python_project_taint import (
    track_python_project_taint,
)
from core_engine.verifiers.languages.python.validate_python_project_code_verification import (
    validate_python_project_code_verification,
)
from core_engine.verifiers.rules.languages.python.python_cwe_94_eval_exec_rule import (
    python_cwe_94_eval_exec_rule,
)
from local.cli.frontend_result import FrontendResult
from local.cli.pipeline_stage import PipelineStage

from .project_code_preview_build import ProjectCodePreviewBuild


def build_project_code_preview(frontend: FrontendResult) -> ProjectCodePreviewBuild:
    """Return a result only after exhaustive replay against captured sources."""

    if (
        frontend.completed_stage is not PipelineStage.VERIFICATION
        or frontend.language_id is not LanguageId.PYTHON
        or not frontend.modules
    ):
        raise VerifierContractError(
            "Project-code preview requires captured Python verification inputs."
        )
    pairs = tuple(zip(frontend.snapshots, frontend.modules, strict=True))
    policies = (python_cwe_94_eval_exec_rule().taint_policy,)
    limits = SolverLimits()
    tracking = track_python_project_taint(pairs, policies)
    identities = build_python_project_code_execution_evidence(pairs, tracking, policies)
    result = build_python_project_code_verification(
        pairs, tracking, identities, policies, limits
    )
    validate_python_project_code_verification(
        result, pairs, tracking, identities, policies, limits
    )
    module_paths = {
        module.module_id: path
        for module, path in zip(frontend.modules, frontend.relative_paths, strict=True)
    }
    return ProjectCodePreviewBuild(result, module_paths)
