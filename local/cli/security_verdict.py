"""Immutable CLI-layer projection of one project verification run's outcome."""

from dataclasses import dataclass

from core_engine.verifiers import VerificationExecutionStatus
from core_engine.verifiers.project_verification import ProjectVerificationCompleteness

from .security_verdict_status import SecurityVerdictStatus


@dataclass(frozen=True, slots=True)
class SecurityVerdict:
    """Carry Finding presence plus the completeness/limitation context.

    This is a CLI-layer projection, not a field on ProjectVerificationResult
    (VER-M17-3: that contract carries no security-verdict field of any
    kind). completeness/execution_status/limitation_count are always
    surfaced alongside status so a caller can never read status alone as a
    safety claim.
    """

    status: SecurityVerdictStatus
    reason: str
    finding_count: int
    completeness: ProjectVerificationCompleteness | None
    execution_status: VerificationExecutionStatus | None
    limitation_count: int
