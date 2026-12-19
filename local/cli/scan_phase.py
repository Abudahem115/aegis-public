"""Internal execution phases measured by interactive scan progress."""

from enum import StrEnum


class ScanPhase(StrEnum):
    """Ordered front-end phases visible in the scan timing display."""

    DISCOVERY = "discovery"
    VALIDATION = "validation"
    PARSERS = "parsers"
    LINKING = "linking"
    VERIFICATION = "verification"
