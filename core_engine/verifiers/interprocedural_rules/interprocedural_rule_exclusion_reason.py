"""Reasons one MultiHopProcessEvidence record was confidently excluded from a rule."""

from enum import StrEnum


class InterproceduralRuleExclusionReason(StrEnum):
    """Deterministic, confident non-applicability -- not uncertainty."""

    PROCESS_SHAPE_OUTSIDE_SUPPORTED_PROFILE = "PROCESS_SHAPE_OUTSIDE_SUPPORTED_PROFILE"
    SINK_NOT_COVERED_BY_RULE = "SINK_NOT_COVERED_BY_RULE"
