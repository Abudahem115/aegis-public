"""Build bounded Python CWE-427 import search-path semantics.

There is no neutralizer, and the reason is short: quoting a directory name does
not stop the import system searching it. What makes an entry safe is that the
program chose it -- `sys.path.insert(0, os.path.dirname(__file__))` is safe
because nobody outside the program can influence that value, not because the
value was treated in some way. That is a question about provenance, and the
taint analysis has already answered it before this slice runs.

So the only conclusion available is NOT_PRESENT, reached after proving the
candidate means what it says: the profile, the CWE, one of the three declared
mutations, and the argument that becomes the entry.
"""

from ....exceptions import NeutralizationAnalysisError
from ....parsers import ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...contracts import VerificationExecutionStatus
from ...data_flow import DataFlowCompleteness, ModuleDataFlow
from ...neutralization import (
    AnalysisContextKind,
    ImportSearchPathContext,
    NeutralizationEvaluation,
    NeutralizationOutcome,
    analysis_context_sha256,
)
from ...neutralization.constants import (
    NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
    PYTHON_IMPORT_PATH_NEUTRALIZATION_LIMITATIONS,
    PYTHON_IMPORT_PATH_NEUTRALIZATION_PROFILE,
    PYTHON_IMPORT_PATH_NEUTRALIZATION_PROFILE_VERSION,
)
from ...neutralization.neutralization_evaluation_id import (
    neutralization_evaluation_id,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...rules.languages.python.analysis_profile_constants import (
    PYTHON_IMPORT_PATH_SINK_ARGUMENTS,
    PYTHON_IMPORT_SEARCH_PATH_ANALYSIS_PROFILES,
)
from ...taint import ModuleTaint, TaintCompleteness
from .python_candidate_scope_is_self_contained import (
    python_candidate_scope_is_self_contained,
)


def build_python_candidate_import_path_neutralization(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: ImportSearchPathContext,
) -> NeutralizationEvaluation:
    """Classify only a tainted entry added to the import search path."""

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
            "Candidate function is absent from search-path neutralization inputs.",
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
    expected = PYTHON_IMPORT_PATH_SINK_ARGUMENTS.get(candidate.sink_target_path)
    if (
        (rule.analysis_profile_id, rule.analysis_profile_version)
        not in PYTHON_IMPORT_SEARCH_PATH_ANALYSIS_PROFILES
        or rule.cwe_id != "CWE-427"
        or expected is None
        or candidate.sink_argument_index not in expected
    ):
        reasons.add("search_path_profile_does_not_support_rule")
    outcome = NeutralizationOutcome.UNKNOWN
    if not reasons:
        # The only conclusion available. Nothing applied to a directory name
        # stops the import system searching it.
        outcome = NeutralizationOutcome.NOT_PRESENT
        reasons.add("no_recognized_search_path_neutralization")
    return NeutralizationEvaluation(
        neutralization_schema_version=NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
        evaluation_id=neutralization_evaluation_id(
            candidate,
            snapshot.sha256,
            context,
            PYTHON_IMPORT_PATH_NEUTRALIZATION_PROFILE,
            PYTHON_IMPORT_PATH_NEUTRALIZATION_PROFILE_VERSION,
        ),
        profile_id=PYTHON_IMPORT_PATH_NEUTRALIZATION_PROFILE,
        profile_version=PYTHON_IMPORT_PATH_NEUTRALIZATION_PROFILE_VERSION,
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        candidate_id=candidate.candidate_id,
        module_id=module.module_id,
        function_definition_id=candidate.function_definition_id,
        source_sha256=snapshot.sha256,
        context_id=context.context_id,
        context_version=context.context_version,
        context_sha256=analysis_context_sha256(context),
        context_kind=AnalysisContextKind.IMPORT_SEARCH_PATH,
        shell_profile=None,
        sink_target_path=candidate.sink_target_path,
        sink_argument_index=candidate.sink_argument_index,
        sink_span=candidate.sink_span,
        outcome=outcome,
        evidence=(),
        reason_codes=tuple(sorted(reasons)),
        limitations=PYTHON_IMPORT_PATH_NEUTRALIZATION_LIMITATIONS,
    )
