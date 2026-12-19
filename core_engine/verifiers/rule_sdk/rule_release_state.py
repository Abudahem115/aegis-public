"""Release gates for verifier rules registered with the product."""

from enum import StrEnum


class RuleReleaseState(StrEnum):
    """Separate development fixtures from reviewed product policy."""

    EXPERIMENTAL = "experimental"
    REVIEWED = "reviewed"
