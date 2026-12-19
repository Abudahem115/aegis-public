"""Immutable module result from one pre-solver taint rule."""

from dataclasses import dataclass

from ...parsers import LanguageId
from ..contracts import VerificationExecutionStatus
from .rule_candidate import RuleCandidate
from .rule_uncertainty import RuleUncertainty


@dataclass(frozen=True, slots=True)
class TaintRuleResult:
    """Report rule candidates and coverage without solver truth values."""

    rule_result_schema_version: str
    taint_schema_version: str
    module_id: str
    path: str
    source_sha256: str
    language_id: LanguageId
    policy_id: str
    policy_version: str
    policy_sha256: str
    rule_id: str
    rule_version: str
    cwe_id: str
    execution_status: VerificationExecutionStatus
    candidates: tuple[RuleCandidate, ...]
    uncertainties: tuple[RuleUncertainty, ...]
