"""Fail-closed validation for immutable verifier RuleRegistry state."""

from collections.abc import Mapping

from .constants import MAX_RULE_MANIFESTS, RULE_REGISTRY_SCHEMA_VERSION
from .rule_manifest import RuleManifest
from .rule_manifest_contract_error import rule_manifest_contract_error
from .rule_manifest_order_key import rule_manifest_order_key
from .rule_reference import RuleReference
from .rule_reference_contract_error import rule_reference_contract_error
from .rule_reference_order_key import rule_reference_order_key
from .rule_registry import RuleRegistry
from .rule_registry_id import rule_registry_id


def rule_registry_contract_error(registry: object) -> str | None:
    """Return the first forged, unordered, duplicate, or mismatched entry."""

    if not isinstance(registry, RuleRegistry):
        return f"Expected RuleRegistry, got {type(registry).__name__}."
    if registry.registry_schema_version != RULE_REGISTRY_SCHEMA_VERSION:
        return "RuleRegistry.registry_schema_version is unsupported."
    if (
        not isinstance(registry.manifests, Mapping)
        or not registry.manifests
        or len(registry.manifests) > MAX_RULE_MANIFESTS
    ):
        return "RuleRegistry.manifests must be a non-empty bounded mapping."
    references = tuple(registry.manifests)
    if any(not isinstance(reference, RuleReference) for reference in references):
        return "RuleRegistry contains a malformed RuleReference key."
    for reference in references:
        reference_error = rule_reference_contract_error(reference)
        if reference_error is not None:
            return f"RuleRegistry contains an invalid reference: {reference_error}"
    if references != tuple(sorted(references, key=rule_reference_order_key)):
        return "RuleRegistry references must be explicitly ordered."
    manifests = tuple(registry.manifests.values())
    if any(not isinstance(manifest, RuleManifest) for manifest in manifests):
        return "RuleRegistry contains a malformed RuleManifest value."
    if manifests != tuple(sorted(manifests, key=rule_manifest_order_key)):
        return "RuleRegistry manifests must follow canonical rule order."
    for reference, manifest in registry.manifests.items():
        manifest_error = rule_manifest_contract_error(manifest)
        if manifest_error is not None:
            return f"RuleRegistry contains an invalid manifest: {manifest_error}"
        definition = manifest.definition
        if reference != RuleReference(definition.rule_id, definition.rule_version):
            return "RuleRegistry key does not match its manifest rule identity."
    expected_id = rule_registry_id(registry.registry_schema_version, manifests)
    if registry.registry_id != expected_id:
        return "RuleRegistry.registry_id digest mismatch."
    return None
