"""Fail-closed structural and semantic validation for RuleManifest."""

import re

from ..rules import (
    TaintRuleDefinition,
    taint_rule_definition_contract_error,
    taint_rule_definition_sha256,
)
from .constants import (
    MAX_ANALYSIS_PROFILE_ID_LENGTH,
    MAX_ANALYSIS_PROFILE_VERSION_LENGTH,
    MAX_RULE_EVIDENCE_REFERENCE_LENGTH,
    MAX_RULE_EVIDENCE_REFERENCES,
    MAX_RULE_LIMITATION_LENGTH,
    MAX_RULE_LIMITATIONS,
    RULE_MANIFEST_SCHEMA_VERSION,
)
from .rule_manifest import RuleManifest
from .rule_manifest_id import rule_manifest_id
from .rule_pipeline_kind import RulePipelineKind
from .rule_release_state import RuleReleaseState


def rule_manifest_contract_error(manifest: object) -> str | None:
    """Return the first malformed, forged, or incomplete manifest field."""

    if not isinstance(manifest, RuleManifest):
        return f"Expected RuleManifest, got {type(manifest).__name__}."
    if manifest.manifest_schema_version != RULE_MANIFEST_SCHEMA_VERSION:
        return "RuleManifest.manifest_schema_version is unsupported."
    if not isinstance(manifest.definition, TaintRuleDefinition):
        return "RuleManifest.definition must be a TaintRuleDefinition."
    definition_error = taint_rule_definition_contract_error(manifest.definition)
    if definition_error is not None:
        return f"RuleManifest.definition is invalid: {definition_error}"
    expected_definition_sha256 = taint_rule_definition_sha256(manifest.definition)
    if manifest.definition_sha256 != expected_definition_sha256:
        return "RuleManifest.definition_sha256 does not bind the supplied rule."
    if not isinstance(manifest.pipeline_kind, RulePipelineKind):
        return "RuleManifest.pipeline_kind must be a RulePipelineKind member."
    if (
        not isinstance(manifest.analysis_profile_id, str)
        or len(manifest.analysis_profile_id) > MAX_ANALYSIS_PROFILE_ID_LENGTH
        or re.fullmatch(
            r"[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?",
            manifest.analysis_profile_id,
        )
        is None
    ):
        return "RuleManifest.analysis_profile_id is malformed."
    if (
        not isinstance(manifest.analysis_profile_version, str)
        or len(manifest.analysis_profile_version) > MAX_ANALYSIS_PROFILE_VERSION_LENGTH
        or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", manifest.analysis_profile_version)
        is None
    ):
        return "RuleManifest.analysis_profile_version must be an explicit SemVer."
    if (
        manifest.analysis_profile_id != manifest.definition.analysis_profile_id
        or manifest.analysis_profile_version
        != manifest.definition.analysis_profile_version
    ):
        return "RuleManifest analysis profile does not match the rule definition."
    if not isinstance(manifest.release_state, RuleReleaseState):
        return "RuleManifest.release_state must be a RuleReleaseState member."
    if (
        not isinstance(manifest.limitations, tuple)
        or not manifest.limitations
        or len(manifest.limitations) > MAX_RULE_LIMITATIONS
        or any(
            not isinstance(item, str)
            or not item
            or "\x00" in item
            or len(item) > MAX_RULE_LIMITATION_LENGTH
            for item in manifest.limitations
        )
        or manifest.limitations != tuple(sorted(set(manifest.limitations)))
    ):
        return "RuleManifest.limitations must be a non-empty ordered unique tuple."
    if (
        not isinstance(manifest.evidence_references, tuple)
        or len(manifest.evidence_references) > MAX_RULE_EVIDENCE_REFERENCES
        or any(
            not isinstance(item, str)
            or not item
            or "\x00" in item
            or len(item) > MAX_RULE_EVIDENCE_REFERENCE_LENGTH
            for item in manifest.evidence_references
        )
        or manifest.evidence_references
        != tuple(sorted(set(manifest.evidence_references)))
    ):
        return "RuleManifest.evidence_references must be an ordered unique tuple."
    if (
        manifest.release_state is RuleReleaseState.REVIEWED
        and not manifest.evidence_references
    ):
        return "A REVIEWED RuleManifest requires at least one evidence reference."
    expected_manifest_id = rule_manifest_id(
        manifest.manifest_schema_version,
        manifest.definition_sha256,
        manifest.pipeline_kind,
        manifest.analysis_profile_id,
        manifest.analysis_profile_version,
        manifest.release_state,
        manifest.limitations,
        manifest.evidence_references,
    )
    if manifest.manifest_id != expected_manifest_id:
        return "RuleManifest.manifest_id digest mismatch."
    return None
