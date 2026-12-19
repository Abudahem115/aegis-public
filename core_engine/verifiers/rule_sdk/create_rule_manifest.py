"""Canonical constructor for one immutable verifier rule manifest."""

from ...exceptions import VerifierContractError
from ..rules import (
    TaintRuleDefinition,
    taint_rule_definition_sha256,
    validate_taint_rule_definition,
)
from .constants import (
    MAX_RULE_EVIDENCE_REFERENCES,
    MAX_RULE_LIMITATIONS,
    RULE_MANIFEST_SCHEMA_VERSION,
)
from .rule_manifest import RuleManifest
from .rule_manifest_id import rule_manifest_id
from .rule_pipeline_kind import RulePipelineKind
from .rule_release_state import RuleReleaseState
from .validate_rule_manifest import validate_rule_manifest


def create_rule_manifest(
    definition: TaintRuleDefinition,
    pipeline_kind: RulePipelineKind,
    analysis_profile_id: str,
    analysis_profile_version: str,
    release_state: RuleReleaseState,
    limitations: tuple[str, ...],
    evidence_references: tuple[str, ...],
) -> RuleManifest:
    """Canonicalize author metadata and bind it to exact rule semantics."""

    validate_taint_rule_definition(definition)
    if (
        not isinstance(pipeline_kind, RulePipelineKind)
        or not isinstance(release_state, RuleReleaseState)
        or not isinstance(analysis_profile_id, str)
        or not isinstance(analysis_profile_version, str)
        or not isinstance(limitations, tuple)
        or len(limitations) > MAX_RULE_LIMITATIONS
        or any(not isinstance(item, str) for item in limitations)
        or not isinstance(evidence_references, tuple)
        or len(evidence_references) > MAX_RULE_EVIDENCE_REFERENCES
        or any(not isinstance(item, str) for item in evidence_references)
    ):
        raise VerifierContractError(
            "Rule manifest construction received malformed typed metadata."
        )
    canonical_limitations = tuple(sorted(set(limitations)))
    canonical_evidence = tuple(sorted(set(evidence_references)))
    definition_sha256 = taint_rule_definition_sha256(definition)
    manifest_id = rule_manifest_id(
        RULE_MANIFEST_SCHEMA_VERSION,
        definition_sha256,
        pipeline_kind,
        analysis_profile_id,
        analysis_profile_version,
        release_state,
        canonical_limitations,
        canonical_evidence,
    )
    manifest = RuleManifest(
        manifest_schema_version=RULE_MANIFEST_SCHEMA_VERSION,
        manifest_id=manifest_id,
        definition_sha256=definition_sha256,
        definition=definition,
        pipeline_kind=pipeline_kind,
        analysis_profile_id=analysis_profile_id,
        analysis_profile_version=analysis_profile_version,
        release_state=release_state,
        limitations=canonical_limitations,
        evidence_references=canonical_evidence,
    )
    validate_rule_manifest(manifest)
    return manifest
