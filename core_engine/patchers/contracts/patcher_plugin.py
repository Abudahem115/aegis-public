"""Language-plugin contract for deterministic patch-proposal synthesis."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

from ...parsers import LanguageId

if TYPE_CHECKING:
    from ...parsers import ProjectModule
    from ...validation import FileSnapshot
    from ...verifiers.contracts import Finding
    from ...verifiers.interprocedural_findings import InterproceduralFinding
    from ...verifiers.project_verification import ProjectVerificationResult
    from .patch_proposal import PatchProposal


@runtime_checkable
class PatcherPlugin(Protocol):
    """Minimum contract implemented by every language-specific patch synthesizer."""

    language_id: LanguageId
    plugin_id: str
    plugin_version: str
    semantic_sha256: str

    def propose(
        self,
        snapshot: FileSnapshot,
        module: ProjectModule,
        baseline_result: ProjectVerificationResult,
        finding: Finding | InterproceduralFinding,
    ) -> tuple[PatchProposal, ...]:
        """Derive zero or more deterministic candidate fixes for one finding."""
        ...
