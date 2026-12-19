"""Resolve one exact verifier rule manifest without fallback guessing."""

from ...exceptions import VerifierContractError
from .rule_manifest import RuleManifest
from .rule_reference import RuleReference
from .rule_registry import RuleRegistry
from .validate_rule_manifest import validate_rule_manifest
from .validate_rule_reference import validate_rule_reference
from .validate_rule_registry import validate_rule_registry


def get_rule_manifest(
    registry: RuleRegistry,
    reference: RuleReference,
) -> RuleManifest:
    """Return a registered exact version or fail closed with no latest alias."""

    validate_rule_registry(registry)
    validate_rule_reference(reference)
    try:
        manifest = registry.manifests[reference]
    except KeyError as error:
        raise VerifierContractError(
            "Requested verifier rule is not registered.",
            f"Rule: {reference.rule_id}@{reference.rule_version}.",
        ) from error
    validate_rule_manifest(manifest)
    return manifest
