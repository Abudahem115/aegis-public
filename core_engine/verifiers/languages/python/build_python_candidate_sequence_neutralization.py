"""Build bounded Python CWE-125 index-bounds semantics.

Nothing neutralizes an index that names no element. There is no `shlex.quote`
for `lst[5]`, and there is no defensive wrapper this profile recognizes -- a
`try/except IndexError` around the read catches the crash rather than making
the index valid, and calling that neutralization would be reporting a program
as correct because it survives being wrong.

So this slice can only reach NOT_PRESENT or UNKNOWN, like the SQL, code and
path profiles. What is unusual is where the proof lives: the parser already
counted the list and read the index, so by the time a candidate exists the
range question is answered. This layer checks that the candidate really is the
shape the profile supports and states the reason; it does not re-derive it.

In C, CWE-125 discloses whatever the neighbouring bytes held. In Python it
raises `IndexError`, so what this rule claims is a crash, and the limitation
list says so rather than leaving a reader to assume the stronger claim.
"""

from ....exceptions import NeutralizationAnalysisError
from ....parsers import ProjectModule
from ....parsers.languages.python.python_sequence_index_targets import (
    PYTHON_INDEXED_READ_TARGET,
)
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...contracts import VerificationExecutionStatus
from ...data_flow import DataFlowCompleteness, ModuleDataFlow
from ...neutralization import (
    AnalysisContextKind,
    NeutralizationEvaluation,
    NeutralizationEvidence,
    NeutralizationOutcome,
    SequenceBoundsContext,
    analysis_context_sha256,
)
from ...neutralization.constants import (
    NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
    PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_LIMITATIONS,
    PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_PROFILE,
    PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_PROFILE_VERSION,
)
from ...neutralization.neutralization_evaluation_id import (
    neutralization_evaluation_id,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...rules.languages.python.analysis_profile_constants import (
    PYTHON_SEQUENCE_BOUNDS_ANALYSIS_PROFILES,
)
from ...taint import ModuleTaint, TaintCompleteness
from .python_candidate_scope_is_self_contained import (
    python_candidate_scope_is_self_contained,
)


def build_python_candidate_sequence_neutralization(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: SequenceBoundsContext,
) -> NeutralizationEvaluation:
    """Classify an out-of-range index read as unneutralized, or unknown."""

    reasons: set[str] = set()
    function_flows = tuple(
        value
        for value in data_flow.functions
        if value.definition_id == candidate.function_definition_id
    )
    function_taints = tuple(
        value
        for value in module_taint.functions
        if value.definition_id == candidate.function_definition_id
    )
    if len(function_flows) != 1 or len(function_taints) != 1:
        raise NeutralizationAnalysisError(
            "Candidate function is absent from sequence neutralization inputs.",
            f"Candidate: {candidate.candidate_id}.",
        )
    self_contained = python_candidate_scope_is_self_contained(
        graph, data_flow, module_taint, candidate
    )
    if (
        rule_result.execution_status is not VerificationExecutionStatus.COMPLETE
        and not self_contained
    ):
        reasons.add("upstream_rule_result_partial")
    if function_flows[0].completeness is not DataFlowCompleteness.COMPLETE:
        reasons.add("upstream_data_flow_partial")
    if function_taints[0].completeness is not TaintCompleteness.COMPLETE:
        reasons.add("upstream_taint_partial")
    if (
        (rule.analysis_profile_id, rule.analysis_profile_version)
        not in PYTHON_SEQUENCE_BOUNDS_ANALYSIS_PROFILES
        or rule.cwe_id != "CWE-125"
        or candidate.sink_target_path != PYTHON_INDEXED_READ_TARGET
        or candidate.sink_argument_index != 0
    ):
        reasons.add("sequence_profile_does_not_support_rule")
    evidence: tuple[NeutralizationEvidence, ...] = ()
    outcome = NeutralizationOutcome.UNKNOWN
    if not reasons:
        outcome = NeutralizationOutcome.NOT_PRESENT
        reasons.add("no_recognized_index_neutralization")
    return NeutralizationEvaluation(
        neutralization_schema_version=NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
        evaluation_id=neutralization_evaluation_id(
            candidate,
            snapshot.sha256,
            context,
            PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_PROFILE,
            PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_PROFILE_VERSION,
        ),
        profile_id=PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_PROFILE,
        profile_version=PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_PROFILE_VERSION,
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        candidate_id=candidate.candidate_id,
        module_id=module.module_id,
        function_definition_id=candidate.function_definition_id,
        source_sha256=snapshot.sha256,
        context_id=context.context_id,
        context_version=context.context_version,
        context_sha256=analysis_context_sha256(context),
        context_kind=AnalysisContextKind.SEQUENCE_BOUNDS,
        shell_profile=None,
        sink_target_path=candidate.sink_target_path,
        sink_argument_index=candidate.sink_argument_index,
        sink_span=candidate.sink_span,
        outcome=outcome,
        evidence=evidence,
        reason_codes=tuple(sorted(reasons)),
        limitations=PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_LIMITATIONS,
    )
