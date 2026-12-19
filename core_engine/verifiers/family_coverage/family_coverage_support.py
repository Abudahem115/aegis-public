"""Precision level declared for one family-relevant Python call surface."""

from enum import StrEnum


class FamilyCoverageSupport(StrEnum):
    """Separate exact executable rules from conservative coverage boundaries."""

    PRECISE_RULE = "precise_rule"
    CONSERVATIVE_BOUNDARY = "conservative_boundary"
