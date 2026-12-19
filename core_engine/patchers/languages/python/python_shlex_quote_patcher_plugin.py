"""Python patcher plugin: shlex.quote codemod for the closed local CWE-78 profile."""

import hashlib
import json

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ....verifiers.contracts import Finding
from ....verifiers.interprocedural_findings import InterproceduralFinding
from ....verifiers.project_verification import ProjectVerificationResult
from ...contracts import PatchProposal
from .python_cwe78_local_shlex_quote_wrap import (
    CODEMOD_STRATEGY_ID,
    CODEMOD_STRATEGY_VERSION,
    python_cwe78_local_shlex_quote_wrap,
)

_PLUGIN_ID = "AEGIS.PATCH.PYTHON.SHLEX-QUOTE"
_PLUGIN_VERSION = "1.0.0"
_SEMANTIC_SHA256 = hashlib.sha256(
    json.dumps(
        {
            "codemod_strategy_id": CODEMOD_STRATEGY_ID,
            "codemod_strategy_version": CODEMOD_STRATEGY_VERSION,
            "plugin_id": _PLUGIN_ID,
            "plugin_version": _PLUGIN_VERSION,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
).hexdigest()


class PythonShlexQuotePatcherPlugin:
    """Stateless plugin producing shlex.quote proposals for local CWE-78 findings."""

    language_id = LanguageId.PYTHON
    plugin_id = _PLUGIN_ID
    plugin_version = _PLUGIN_VERSION
    semantic_sha256 = _SEMANTIC_SHA256

    def propose(
        self,
        snapshot: FileSnapshot,
        module: ProjectModule,
        baseline_result: ProjectVerificationResult,
        finding: Finding | InterproceduralFinding,
    ) -> tuple[PatchProposal, ...]:
        """Return zero or one deterministic shlex.quote wrap proposal."""

        proposal = python_cwe78_local_shlex_quote_wrap(
            snapshot, module, baseline_result, finding
        )
        if proposal is None:
            return ()
        return (proposal,)
