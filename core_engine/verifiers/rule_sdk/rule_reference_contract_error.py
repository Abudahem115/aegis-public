"""Fail-closed validation for an exact version-qualified RuleReference."""

from ..rules.limits import MAX_RULE_ID_LENGTH, MAX_RULE_VERSION_LENGTH
from .rule_reference import RuleReference


def rule_reference_contract_error(reference: object) -> str | None:
    """Return the first malformed exact rule-reference field."""

    if not isinstance(reference, RuleReference):
        return f"Expected RuleReference, got {type(reference).__name__}."
    if (
        not isinstance(reference.rule_id, str)
        or not reference.rule_id
        or "\x00" in reference.rule_id
        or len(reference.rule_id) > MAX_RULE_ID_LENGTH
        or not isinstance(reference.rule_version, str)
        or not reference.rule_version
        or "\x00" in reference.rule_version
        or len(reference.rule_version) > MAX_RULE_VERSION_LENGTH
    ):
        return "RuleReference requires bounded non-empty rule ID and version strings."
    return None
