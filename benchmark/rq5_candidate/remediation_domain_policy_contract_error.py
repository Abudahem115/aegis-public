"""Fail-closed validation for an explicit RQ5 development repair policy."""

import re

from .remediation_domain_policy import RemediationDomainPolicy


def remediation_domain_policy_contract_error(value: object) -> str | None:
    """Return the first unsafe or ambiguous policy property."""

    if not isinstance(value, RemediationDomainPolicy):
        return "expected RemediationDomainPolicy"
    if (
        type(value.policy_id) is not str
        or type(value.policy_version) is not str
        or re.fullmatch(r"[A-Z][A-Z0-9_.-]{2,127}", value.policy_id) is None
        or re.fullmatch(r"[1-9][0-9]*\.[0-9]+\.[0-9]+", value.policy_version) is None
        or len(value.policy_version) > 32
    ):
        return "policy identity is malformed"
    if (
        type(value.allowed_commands) is not tuple
        or type(value.allowed_integer_expressions) is not tuple
    ):
        return "policy domains must be immutable tuples"
    if not value.allowed_commands and not value.allowed_integer_expressions:
        return "policy preserves no declared behavior"
    if (
        len(value.allowed_commands) > 128
        or any(
            type(command) is not str
            or re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._+-]{0,63}", command) is None
            for command in value.allowed_commands
        )
        or len(set(value.allowed_commands)) != len(value.allowed_commands)
    ):
        return "allowed commands must be unique bounded executable names"
    if len(value.allowed_integer_expressions) > 128 or any(
        type(entry) is not tuple or len(entry) != 2
        for entry in value.allowed_integer_expressions
    ):
        return "allowed integer expressions must be bounded immutable pairs"
    if any(
        type(expression) is not str
        or not expression
        or len(expression) > 256
        or "\x00" in expression
        or type(result) is not int
        or not -(2**63) <= result < 2**63
        for expression, result in value.allowed_integer_expressions
    ):
        return "allowed integer expressions or results are malformed"
    expressions = [expression for expression, _ in value.allowed_integer_expressions]
    if len(set(expressions)) != len(expressions):
        return "allowed integer expressions are malformed or duplicated"
    return None
