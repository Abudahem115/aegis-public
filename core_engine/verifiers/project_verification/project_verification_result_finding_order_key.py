"""Explicit deterministic ordering for ProjectVerificationResult.findings."""

from ..interprocedural_findings import InterproceduralFinding


def project_verification_result_finding_order_key(
    finding: InterproceduralFinding,
) -> str:
    """Order findings by their own canonical identity digest."""

    return finding.finding_id
