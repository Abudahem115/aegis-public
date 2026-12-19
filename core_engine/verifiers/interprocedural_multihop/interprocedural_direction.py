"""Direction of interprocedural transition."""

from enum import StrEnum


class InterproceduralDirection(StrEnum):
    """Direction of flow propagation across procedure boundaries."""

    CALLER_TO_CALLEE = "CALLER_TO_CALLEE"
    CALLEE_TO_CALLER = "CALLEE_TO_CALLER"
