"""Analytical completeness of one project verification run.

Deliberately independent from VerificationExecutionStatus: execution_status
reports whether each underlying pipeline (intraprocedural, interprocedural)
structurally finished running; completeness reports whether the resulting
security picture is actually certain. The two must never be conflated --
InterproceduralRuleResult.execution_status is structurally always PARTIAL
for real evidence (M12's control_kinds gap), which would make execution_status
alone a permanently-pessimistic, uninformative gate for a project result.
"""

from enum import StrEnum


class ProjectVerificationCompleteness(StrEnum):
    """Whether every underlying analysis dimension resolved with certainty."""

    COMPLETE = "complete"
    PARTIAL = "partial"
