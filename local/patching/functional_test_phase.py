"""Identity of the project state exercised by a functional test run."""

from enum import StrEnum


class FunctionalTestPhase(StrEnum):
    """Name the baseline, temporary-patch, and final-written test boundaries."""

    BASELINE = "baseline"
    PATCHED = "patched"
    FINAL = "final"
