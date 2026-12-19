"""Terminal status of one isolated application test run."""

from enum import StrEnum


class FunctionalTestStatus(StrEnum):
    """Separate application behavior evidence from security verification."""

    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    NOT_RUN = "not_run"
