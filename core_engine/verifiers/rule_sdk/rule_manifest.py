"""Immutable reviewed metadata binding a rule to one analysis profile."""

from dataclasses import dataclass

from ..rules import TaintRuleDefinition
from .rule_pipeline_kind import RulePipelineKind
from .rule_release_state import RuleReleaseState


@dataclass(frozen=True, slots=True)
class RuleManifest:
    """Bind rule semantics, dispatch, maturity, limitations, and evidence."""

    manifest_schema_version: str
    manifest_id: str
    definition_sha256: str
    definition: TaintRuleDefinition
    pipeline_kind: RulePipelineKind
    analysis_profile_id: str
    analysis_profile_version: str
    release_state: RuleReleaseState
    limitations: tuple[str, ...]
    evidence_references: tuple[str, ...]
