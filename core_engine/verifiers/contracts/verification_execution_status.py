"""Whole-run execution states, independent from solver outcomes."""

from enum import StrEnum


class VerificationExecutionStatus(StrEnum):
    """Whether a verification run or one rule evaluation executed completely."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    ERROR = "error"
    NOT_RUN = "not_run"
