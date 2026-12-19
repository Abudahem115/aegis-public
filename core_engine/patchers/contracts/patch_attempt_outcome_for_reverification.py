"""Deterministic outcome derivation from one project reverification result."""

from collections import Counter

from ...verifiers import VerificationExecutionStatus
from ...verifiers.project_verification import (
    ProjectVerificationCompleteness,
    ProjectVerificationResult,
    project_verification_result_contract_error,
)
from .patch_attempt_outcome import PatchAttemptOutcome
from .patch_finding_key import patch_finding_key


def patch_attempt_outcome_for_reverification(
    result: ProjectVerificationResult,
    baseline: ProjectVerificationResult | None = None,
    finding_id: str | None = None,
) -> PatchAttemptOutcome:
    """Derive a conservative whole-project outcome from complete evidence only.

    Without a baseline, any finding in the re-scan means the patch did not
    verify, which is right for a project with one finding and nothing else.

    With the baseline and the finding the patch was made for, the other
    findings the baseline already reported are tolerated, so one finding in a
    project with several can be repaired on its own. The re-scan is still of
    the whole project and must still be complete. What it may report is at most
    the baseline's findings less the repaired one, compared by rule, modules
    and data path (`patch_finding_key`) because an edit moves the lines of the
    findings below it. The repaired finding must be gone, and a finding the
    baseline did not report -- one the patch introduced, or the repaired
    finding moved elsewhere -- fails the patch exactly as before. A finding id
    the baseline does not contain tolerates nothing.
    """

    try:
        result_error = project_verification_result_contract_error(result)
    except (AttributeError, KeyError, TypeError, ValueError):
        return PatchAttemptOutcome.INCONCLUSIVE
    if (
        result_error is not None
        or result.execution_status is not VerificationExecutionStatus.COMPLETE
    ):
        return PatchAttemptOutcome.INCONCLUSIVE
    local_findings = (
        result.verification_result.findings
        if result.verification_result is not None
        else ()
    )
    reported = Counter(
        patch_finding_key(finding) for finding in (*local_findings, *result.findings)
    )
    tolerated: Counter[str] = Counter()
    if baseline is not None and finding_id is not None:
        baseline_local = (
            baseline.verification_result.findings
            if baseline.verification_result is not None
            else ()
        )
        baseline_findings = (*baseline_local, *baseline.findings)
        if any(finding.finding_id == finding_id for finding in baseline_findings):
            tolerated = Counter(
                patch_finding_key(finding)
                for finding in baseline_findings
                if finding.finding_id != finding_id
            )
    only_tolerated = not (reported - tolerated)
    if result.completeness is ProjectVerificationCompleteness.COMPLETE:
        if not only_tolerated:
            return PatchAttemptOutcome.STILL_VIOLATING
        return PatchAttemptOutcome.VERIFIED
    # Partial. With any finding beyond the tolerated ones it stays
    # inconclusive, exactly as before this outcome existed. Otherwise it may
    # only be called "finding removed" when every limitation is family-coverage
    # accounting: any partial rule, data flow or verifier result means the
    # absence of a finding could be the absence of an analysis, and that stays
    # inconclusive too.
    if (
        only_tolerated
        and result.verification_result is not None
        and result.verification_result.execution_status
        is VerificationExecutionStatus.COMPLETE
        and result.limitations
        and all(
            limitation.reason_code.startswith("family_coverage_")
            for limitation in result.limitations
        )
    ):
        return PatchAttemptOutcome.FINDING_REMOVED_COVERAGE_PARTIAL
    return PatchAttemptOutcome.INCONCLUSIVE
