"""Derive whole-run execution coverage from rule execution states."""

from .rule_evaluation import RuleEvaluation
from .verification_execution_status import VerificationExecutionStatus


def verification_execution_status_for_rules(
    values: tuple[RuleEvaluation, ...],
) -> VerificationExecutionStatus:
    """Aggregate execution only; never aggregate solver truth values."""

    statuses = tuple(value.execution_status for value in values)
    if any(status is VerificationExecutionStatus.ERROR for status in statuses):
        return VerificationExecutionStatus.ERROR
    if all(status is VerificationExecutionStatus.NOT_RUN for status in statuses):
        return VerificationExecutionStatus.NOT_RUN
    if any(
        status
        in {
            VerificationExecutionStatus.PARTIAL,
            VerificationExecutionStatus.NOT_RUN,
        }
        for status in statuses
    ):
        return VerificationExecutionStatus.PARTIAL
    return VerificationExecutionStatus.COMPLETE
