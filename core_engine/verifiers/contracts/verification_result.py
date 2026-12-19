"""Top-level immutable verification execution result."""

from dataclasses import dataclass

from ...parsers import LanguageId
from .analysis_bound import AnalysisBound
from .finding import Finding
from .rule_evaluation import RuleEvaluation
from .verification_execution_status import VerificationExecutionStatus


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Aggregate execution coverage without aggregating solver truth values."""

    schema_version: str
    result_id: str
    language_id: LanguageId
    execution_status: VerificationExecutionStatus
    rule_evaluations: tuple[RuleEvaluation, ...]
    findings: tuple[Finding, ...]
    uncertainty_reasons: tuple[str, ...]
    limitations: tuple[str, ...]
    aggregation_bounds_profile_id: str
    aggregation_bounds_profile_version: str
    aggregation_bounds_sha256: str
    aggregation_bounds: tuple[AnalysisBound, ...]
