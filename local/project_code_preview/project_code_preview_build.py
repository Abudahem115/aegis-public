"""Typed source-bound inputs retained while composing the preview report."""

from dataclasses import dataclass

from core_engine.verifiers.project_code_violation import ProjectCodeVerificationResult


@dataclass(frozen=True, slots=True)
class ProjectCodePreviewBuild:
    """Carry the verified result and its deterministic presentation paths."""

    result: ProjectCodeVerificationResult
    module_paths: dict[str, str]
