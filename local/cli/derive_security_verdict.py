"""Pure derivation of a CLI SecurityVerdict from a project verification result."""

from core_engine.verifiers.project_verification import (
    ProjectVerificationCompleteness,
    ProjectVerificationResult,
)

from .constants import (
    SECURITY_VERDICT_FINDINGS_PRESENT_REASON,
    SECURITY_VERDICT_INCONCLUSIVE_REASON,
    SECURITY_VERDICT_NO_FINDINGS_REASON,
    SECURITY_VERDICT_REASON,
)
from .security_verdict import SecurityVerdict
from .security_verdict_status import SecurityVerdictStatus


def derive_security_verdict(
    result: ProjectVerificationResult | None,
) -> SecurityVerdict:
    """Project a ProjectVerificationResult into a CLI-facing SecurityVerdict.

    result is None when verification did not run at all (the only case
    that produces NOT_AVAILABLE). Otherwise:

    - Any Finding, from either pipeline, is FINDINGS_DETECTED regardless of
      completeness -- a genuine violation was proven within its modeled
      scope even if other parts of the run stayed uncertain.
    - Zero Findings with completeness PARTIAL is INCONCLUSIVE, not
      NO_FINDINGS_DETECTED -- absence of a Finding cannot be told apart
      from unexplored scope when the run itself was not certain.
    - Zero Findings with completeness COMPLETE is NO_FINDINGS_DETECTED.

    Finding presence spans both pipelines: result.findings holds only
    interprocedural Findings, and intraprocedural Findings live separately
    in result.verification_result.findings (the two pipelines are never
    merged into one Finding-type list, VER-M17-1) -- counting only one
    side would silently under-report a real violation.
    """

    if result is None:
        return SecurityVerdict(
            status=SecurityVerdictStatus.NOT_AVAILABLE,
            reason=SECURITY_VERDICT_REASON,
            finding_count=0,
            completeness=None,
            execution_status=None,
            limitation_count=0,
        )

    intraprocedural_finding_count = (
        len(result.verification_result.findings)
        if result.verification_result is not None
        else 0
    )
    finding_count = len(result.findings) + intraprocedural_finding_count
    if finding_count > 0:
        status = SecurityVerdictStatus.FINDINGS_DETECTED
        reason = SECURITY_VERDICT_FINDINGS_PRESENT_REASON
    elif result.completeness is ProjectVerificationCompleteness.PARTIAL:
        status = SecurityVerdictStatus.INCONCLUSIVE
        reason = SECURITY_VERDICT_INCONCLUSIVE_REASON
    else:
        status = SecurityVerdictStatus.NO_FINDINGS_DETECTED
        reason = SECURITY_VERDICT_NO_FINDINGS_REASON

    return SecurityVerdict(
        status=status,
        reason=reason,
        finding_count=finding_count,
        completeness=result.completeness,
        execution_status=result.execution_status,
        limitation_count=len(result.limitations),
    )
