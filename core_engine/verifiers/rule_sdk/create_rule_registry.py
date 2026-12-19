"""Canonical constructor for an immutable explicit verifier rule registry."""

from types import MappingProxyType

from ...exceptions import VerifierContractError
from .constants import MAX_RULE_MANIFESTS, RULE_REGISTRY_SCHEMA_VERSION
from .rule_manifest import RuleManifest
from .rule_manifest_order_key import rule_manifest_order_key
from .rule_reference import RuleReference
from .rule_registry import RuleRegistry
from .rule_registry_id import rule_registry_id
from .validate_rule_manifest import validate_rule_manifest


def create_rule_registry(manifests: tuple[RuleManifest, ...]) -> RuleRegistry:
    """Validate, order, deduplicate, identify, and defensively freeze rules."""

    if (
        not isinstance(manifests, tuple)
        or not manifests
        or len(manifests) > MAX_RULE_MANIFESTS
    ):
        raise VerifierContractError("Rule registry input must be a non-empty tuple.")
    for manifest in manifests:
        validate_rule_manifest(manifest)
    ordered_manifests = tuple(sorted(manifests, key=rule_manifest_order_key))
    by_reference: dict[RuleReference, RuleManifest] = {}
    for manifest in ordered_manifests:
        definition = manifest.definition
        reference = RuleReference(definition.rule_id, definition.rule_version)
        if reference in by_reference:
            raise VerifierContractError(
                "Rule registry contains a duplicate rule identity.",
                f"Rule: {reference.rule_id}@{reference.rule_version}.",
            )
        by_reference[reference] = manifest
    registry_id = rule_registry_id(RULE_REGISTRY_SCHEMA_VERSION, ordered_manifests)
    return RuleRegistry(
        registry_schema_version=RULE_REGISTRY_SCHEMA_VERSION,
        registry_id=registry_id,
        manifests=MappingProxyType(by_reference),
    )
