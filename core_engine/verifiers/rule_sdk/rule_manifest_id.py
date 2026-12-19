"""Canonical SHA-256 identity for one verifier rule manifest."""

import json
from hashlib import sha256

from .rule_pipeline_kind import RulePipelineKind
from .rule_release_state import RuleReleaseState


def rule_manifest_id(
    manifest_schema_version: str,
    definition_sha256: str,
    pipeline_kind: RulePipelineKind,
    analysis_profile_id: str,
    analysis_profile_version: str,
    release_state: RuleReleaseState,
    limitations: tuple[str, ...],
    evidence_references: tuple[str, ...],
) -> str:
    """Hash every dispatch and assurance field that changes rule meaning."""

    payload = {
        "manifest_schema_version": manifest_schema_version,
        "definition_sha256": definition_sha256,
        "pipeline_kind": pipeline_kind.value,
        "analysis_profile_id": analysis_profile_id,
        "analysis_profile_version": analysis_profile_version,
        "release_state": release_state.value,
        "limitations": list(limitations),
        "evidence_references": list(evidence_references),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
