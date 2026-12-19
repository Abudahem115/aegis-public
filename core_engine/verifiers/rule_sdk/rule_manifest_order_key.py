"""Canonical ordering key for immutable verifier rule manifests."""

from .rule_manifest import RuleManifest


def rule_manifest_order_key(manifest: RuleManifest) -> tuple[str, str, str]:
    """Order manifests by rule identity and semantic digest."""

    definition = manifest.definition
    return definition.rule_id, definition.rule_version, manifest.manifest_id
