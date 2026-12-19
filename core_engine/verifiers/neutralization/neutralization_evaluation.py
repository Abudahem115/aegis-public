"""Immutable candidate-local neutralization evaluation."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .analysis_context_kind import AnalysisContextKind
from .neutralization_evidence import NeutralizationEvidence
from .neutralization_outcome import NeutralizationOutcome
from .shell_profile import ShellProfile


@dataclass(frozen=True, slots=True)
class NeutralizationEvaluation:
    """Report mechanism semantics without creating a Finding or verdict."""

    neutralization_schema_version: str
    evaluation_id: str
    profile_id: str
    profile_version: str
    rule_id: str
    rule_version: str
    candidate_id: str
    module_id: str
    function_definition_id: str
    source_sha256: str
    context_id: str
    context_version: str
    context_sha256: str
    context_kind: AnalysisContextKind
    shell_profile: ShellProfile | None
    sink_target_path: tuple[str, ...]
    sink_argument_index: int
    sink_span: SourceSpan
    outcome: NeutralizationOutcome
    evidence: tuple[NeutralizationEvidence, ...]
    reason_codes: tuple[str, ...]
    limitations: tuple[str, ...]
