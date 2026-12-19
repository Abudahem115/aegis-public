"""Explicit bases allowed for local findings."""

from enum import StrEnum


class FindingVerificationBasis(StrEnum):
    """Method supporting a finding without implying project-wide proof."""

    BOUNDED_FORMAL_VERIFICATION = "bounded_formal_verification"
