"""Immutable project-wide verification result: intraprocedural + interprocedural.

verification_result carries the intraprocedural side exactly as produced by
the pre-existing, untouched aggregate_verification_result -- embedded whole,
never flattened or re-typed. rule_results/findings carry the interprocedural
side exactly as produced by the pre-existing, untouched
classify_interprocedural_cwe78 -> ... -> create_interprocedural_candidate_finding
chain. Neither pipeline is modified by this type; this is strictly a layer
above both.

candidate_evaluations retains the exact per-candidate solver decision for
every interprocedural candidate -- including the UNSAT and UNKNOWN ones that
produce no Finding -- which neither rule_results (pre-solver by contract)
nor findings (SAT only) can express. See its own module docstring.
"""

from dataclasses import dataclass

from ..contracts import VerificationExecutionStatus, VerificationResult
from ..family_coverage import PythonFamilyCoverageResult
from ..interprocedural_findings import InterproceduralFinding
from ..interprocedural_rules import InterproceduralRuleResult
from .interprocedural_candidate_evaluation import InterproceduralCandidateEvaluation
from .project_verification_completeness import ProjectVerificationCompleteness
from .project_verification_input import ProjectVerificationInput
from .project_verification_limitation import ProjectVerificationLimitation


@dataclass(frozen=True, slots=True)
class ProjectVerificationResult:
    """Aggregate both pipelines' candidates, findings, and uncertainty for one run."""

    result_schema_version: str
    result_id: str
    config_id: str
    project_input: ProjectVerificationInput
    multi_hop_result_id: str | None
    rule_results: tuple[InterproceduralRuleResult, ...]
    candidate_evaluations: tuple[InterproceduralCandidateEvaluation, ...]
    findings: tuple[InterproceduralFinding, ...]
    verification_result: VerificationResult | None
    family_coverage_results: tuple[PythonFamilyCoverageResult, ...]
    limitations: tuple[ProjectVerificationLimitation, ...]
    completeness: ProjectVerificationCompleteness
    execution_status: VerificationExecutionStatus
