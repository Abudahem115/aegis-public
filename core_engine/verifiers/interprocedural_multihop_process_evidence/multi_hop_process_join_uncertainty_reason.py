"""Uncertainty reasons for multi-hop-to-process-invocation matching."""

from enum import StrEnum


class MultiHopProcessJoinUncertaintyReason(StrEnum):
    """Structural causes for a terminal flow not yielding process evidence."""

    TERMINAL_PROCESS_NOT_MATCHED = "TERMINAL_PROCESS_NOT_MATCHED"
    AMBIGUOUS_TERMINAL_PROCESS_MATCH = "AMBIGUOUS_TERMINAL_PROCESS_MATCH"
