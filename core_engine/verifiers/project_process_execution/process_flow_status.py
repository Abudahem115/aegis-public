"""Neutral process-flow correlation states, never security outcomes."""

from enum import StrEnum


class ProcessFlowStatus(StrEnum):
    """CONTEXT_BOUND identifies a process role; it never means SAFE."""

    CONTEXT_BOUND = "CONTEXT_BOUND"
    UNKNOWN = "UNKNOWN"
