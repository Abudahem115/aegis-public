"""Terminal local state of combined security and functional patch evidence."""

from enum import StrEnum


class PatchQualificationState(StrEnum):
    """Prevent security-only outcomes from being mistaken for apply readiness."""

    QUALIFIED = "qualified"
    BASELINE_NOT_PASSED = "baseline_not_passed"
    PATCHED_NOT_PASSED = "patched_not_passed"
