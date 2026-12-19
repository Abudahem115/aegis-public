"""Reverification outcome for one applied patch attempt."""

from enum import StrEnum


class PatchAttemptOutcome(StrEnum):
    """Whether a reverified candidate patch cleared, kept, or left open a finding.

    `FINDING_REMOVED_COVERAGE_PARTIAL` is narrower than it sounds. Every rule
    ran to completion and the whole project re-scanned with no finding at all,
    and the only thing short of complete is the family-coverage accounting: a
    surface the engine could not conclusively evaluate, such as a sink no
    source reaches any more, or a library call it does not model. It is not
    VERIFIED and is never reported as verified; it is the evidence a person
    may still choose to accept, under a different approval phrase.
    """

    VERIFIED = "verified"
    STILL_VIOLATING = "still_violating"
    INCONCLUSIVE = "inconclusive"
    FINDING_REMOVED_COVERAGE_PARTIAL = "finding_removed_coverage_partial"
