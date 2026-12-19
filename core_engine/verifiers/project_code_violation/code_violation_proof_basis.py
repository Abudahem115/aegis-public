"""Separate exact witness composition from refuting a necessary prefix."""

from enum import StrEnum


class CodeViolationProofBasis(StrEnum):
    WITNESS_CONJUNCTION = "witness_conjunction"
    NECESSARY_PREFIX_REFUTATION = "necessary_prefix_refutation"
    UNENCODED = "unencoded"
