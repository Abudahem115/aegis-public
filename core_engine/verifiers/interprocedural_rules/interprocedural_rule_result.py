"""Immutable project-wide result from one interprocedural pre-solver rule."""

from dataclasses import dataclass

from ..contracts import VerificationExecutionStatus
from ..interprocedural_multihop_process_evidence import MultiHopProcessJoinUncertainty
from .interprocedural_rule_candidate import InterproceduralRuleCandidate
from .interprocedural_rule_exclusion import InterproceduralRuleExclusion


@dataclass(frozen=True, slots=True)
class InterproceduralRuleResult:
    """Report interprocedural rule candidates and coverage, no solver truth values."""

    rule_result_schema_version: str
    result_id: str
    multi_hop_result_id: str
    rule_id: str
    rule_version: str
    cwe_id: str
    execution_status: VerificationExecutionStatus
    candidates: tuple[InterproceduralRuleCandidate, ...]
    exclusions: tuple[InterproceduralRuleExclusion, ...]
    uncertainties: tuple[MultiHopProcessJoinUncertainty, ...]
