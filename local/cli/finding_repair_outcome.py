"""What happened to one finding in the repair walk."""

from enum import StrEnum


class FindingRepairOutcome(StrEnum):
    """Separate a person's choice, a finding no step could repair, and a stop.

    STOPPED is the only outcome that ends the walk: its cause (Docker, the
    project's own tests, a refused write) would stop every later finding too.
    """

    REPAIRED = "repaired"
    SKIPPED = "skipped"
    NOT_REPAIRABLE = "not_repairable"
    NOT_REPAIRED = "not_repaired"
    STOPPED = "stopped"
