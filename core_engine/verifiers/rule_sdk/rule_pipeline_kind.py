"""Stable execution-pipeline identities for registered verifier rules."""

from enum import StrEnum


class RulePipelineKind(StrEnum):
    """Select one implemented verifier pipeline without inspecting rule names."""

    INTRAPROCEDURAL_TAINT = "intraprocedural_taint"
    INTERPROCEDURAL_TAINT = "interprocedural_taint"
