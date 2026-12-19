"""Immutable candidate fix for one witnessed verifier finding."""

from dataclasses import dataclass

from ...parsers import LanguageId, ProjectModule, SourceSpan
from ...validation import FileSnapshot
from ...verifiers.contracts import Finding
from ...verifiers.interprocedural_findings import InterproceduralFinding
from ...verifiers.project_verification import ProjectVerificationResult


@dataclass(frozen=True, slots=True)
class PatchProposal:
    """Describe one deterministic AST-node substitution for one finding."""

    proposal_schema_version: str
    proposal_id: str
    baseline_result: ProjectVerificationResult
    finding: Finding | InterproceduralFinding
    source_snapshot: FileSnapshot
    module: ProjectModule
    finding_id: str
    rule_id: str
    rule_version: str
    cwe_id: str
    language_id: LanguageId
    module_id: str
    codemod_strategy_id: str
    codemod_strategy_version: str
    target_span: SourceSpan
    source_sha256: str
    target_source_sha256: str
    replacement_source: str
    rationale: str
    # A top-level module the replacement names, inserted as `import NAME` after
    # the module docstring and any `from __future__` imports when absent. None
    # for every strategy that only rewrites its span, which keeps the identity
    # of those proposals byte-for-byte what it was before the field existed.
    required_import: str | None = None
