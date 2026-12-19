"""CLI-layer verdict status for one project verification run."""

from enum import StrEnum


class SecurityVerdictStatus(StrEnum):
    """Never SAFE or CLEAN (VER-M17-3): these name Finding presence only."""

    NOT_AVAILABLE = "not_available"
    FINDINGS_DETECTED = "findings_detected"
    NO_FINDINGS_DETECTED = "no_findings_detected"
    INCONCLUSIVE = "inconclusive"
