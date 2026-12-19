"""Pure inverse of security_verdict_to_dict, for the JSON worker boundary.

run_scan_command needs a real exit code but only ever sees the v3 report's
coverage dict, not the ProjectVerificationResult itself -- that result was
produced and consumed entirely inside the sandboxed worker subprocess.
Round-tripping through this deserializer keeps exit_code_for_security_verdict
a single pure function shared by any caller, rather than duplicating its
status-to-exit-code logic against raw dict keys.
"""

from typing import Any

from core_engine.verifiers import VerificationExecutionStatus
from core_engine.verifiers.project_verification import ProjectVerificationCompleteness

from .security_verdict import SecurityVerdict
from .security_verdict_status import SecurityVerdictStatus


def security_verdict_from_dict(coverage: dict[str, Any]) -> SecurityVerdict:
    """Reconstruct a SecurityVerdict from a v3 report's coverage block."""

    completeness = coverage["completeness"]
    execution_status = coverage["execution_status"]
    return SecurityVerdict(
        status=SecurityVerdictStatus(coverage["security_verdict"]),
        reason=coverage["reason"],
        finding_count=int(coverage["finding_count"]),
        completeness=(
            ProjectVerificationCompleteness(completeness)
            if completeness is not None
            else None
        ),
        execution_status=(
            VerificationExecutionStatus(execution_status)
            if execution_status is not None
            else None
        ),
        limitation_count=int(coverage["limitation_count"]),
    )
