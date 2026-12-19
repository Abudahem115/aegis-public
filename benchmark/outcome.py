"""Ground-truth labels, observed verdicts, and the three-way outcome cell."""

from enum import StrEnum


class GroundTruthLabel(StrEnum):
    """Adjudicated label. Assigned by a human reviewer, never by the engine."""

    VULNERABLE = "vulnerable"
    SAFE = "safe"
    OUT_OF_SCOPE = "out_of_scope"


class ObservedOutcome(StrEnum):
    """The authoritative project verdict, from coverage.security_verdict."""

    FINDINGS_DETECTED = "findings_detected"
    NO_FINDINGS_DETECTED = "no_findings_detected"
    INCONCLUSIVE = "inconclusive"
    TOOL_FAILURE = "tool_failure"


class OutcomeCell(StrEnum):
    """One cell of the protocol's three-way table.

    FA (false assurance) is deliberately distinct from a plain false negative:
    it names a confident no-findings verdict on a vulnerable sample, which is
    the failure mode RQ1 exists to bound. VA and SA are abstentions, which are
    honest and must never be silently folded into FA.
    """

    TRUE_POSITIVE = "TP"
    FALSE_POSITIVE = "FP"
    TRUE_NEGATIVE = "TN"
    FALSE_ASSURANCE = "FA"
    VULNERABLE_ABSTENTION = "VA"
    SAFE_ABSTENTION = "SA"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    TOOL_FAILURE = "TOOL_FAILURE"
