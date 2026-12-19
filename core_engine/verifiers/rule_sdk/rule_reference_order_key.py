"""Canonical ordering key for version-qualified rule references."""

from .rule_reference import RuleReference


def rule_reference_order_key(reference: RuleReference) -> tuple[str, str]:
    """Order exact rule references independently of mapping insertion order."""

    return reference.rule_id, reference.rule_version
