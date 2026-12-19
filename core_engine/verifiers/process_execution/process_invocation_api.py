"""Supported process-creation API identities."""

from enum import StrEnum


class ProcessInvocationAPI(StrEnum):
    """Exact subprocess entry points in the first Python profile."""

    RUN = "run"
    POPEN = "popen"
    CALL = "call"
    CHECK_CALL = "check_call"
    CHECK_OUTPUT = "check_output"
