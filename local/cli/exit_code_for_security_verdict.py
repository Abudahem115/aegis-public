"""Pure mapping from a SecurityVerdict to the CLI's process exit code."""

from .exit_code import ExitCode
from .security_verdict import SecurityVerdict
from .security_verdict_status import SecurityVerdictStatus


def exit_code_for_security_verdict(verdict: SecurityVerdict) -> ExitCode:
    """Map verdict status to an exit code; never SUCCESS when uncertain.

    NOT_AVAILABLE and NO_FINDINGS_DETECTED both map to SUCCESS -- the
    former because no verification claim was made at all, the latter
    because it names Finding absence only, never project safety
    (VER-M17-3), matching the fail-open exit-status behavior of a
    front-end-only run today. INCONCLUSIVE gets its own distinct code:
    collapsing it into SUCCESS would silently equate "verified clean" with
    "could not fully verify," defeating the reason the status exists.
    """

    if verdict.status is SecurityVerdictStatus.FINDINGS_DETECTED:
        return ExitCode.FINDINGS_PRESENT
    if verdict.status is SecurityVerdictStatus.INCONCLUSIVE:
        return ExitCode.VERIFICATION_INCONCLUSIVE
    return ExitCode.SUCCESS
