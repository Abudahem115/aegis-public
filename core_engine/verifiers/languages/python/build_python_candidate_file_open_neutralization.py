"""Build bounded Python CWE-22 filesystem-path neutralization semantics.

There is no path neutralizer to recognise, and unlike CWE-89 that is not
because the corpus separates safe from vulnerable somewhere else. It is
because the thing the corpus uses as a defence -- `if '../' in bar: return` --
is not one. Rejecting a literal `../` says nothing about `/etc/passwd`, about
`..\\` on Windows, or about a separator the web server decoded before the
program ever saw it. Recording that as NOT_PRESENT would be this engine
asserting a containment proof it does not have.

So the guard is not read here at all. It is answered where it belongs: the
path-constraint encoder refuses a condition it cannot evaluate, and a
candidate whose route to the sink runs through one is UNKNOWN. That is the
honest verdict -- not proven safe, not proven vulnerable.

What this slice does is what the CWE-89 slice does: prove the candidate means
what it says -- profile, CWE, sink and argument -- and then state plainly that
no neutralizer is modeled for a filesystem path.
"""

from ....exceptions import NeutralizationAnalysisError
from ....parsers import ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...contracts import VerificationExecutionStatus
from ...data_flow import DataFlowCompleteness, ModuleDataFlow
from ...neutralization import (
    AnalysisContextKind,
    FilesystemPathContext,
    NeutralizationEvaluation,
    NeutralizationOutcome,
    analysis_context_sha256,
)
from ...neutralization.constants import (
    NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
    PYTHON_FILE_OPEN_NEUTRALIZATION_LIMITATIONS,
    PYTHON_FILE_OPEN_NEUTRALIZATION_PROFILE,
    PYTHON_FILE_OPEN_NEUTRALIZATION_PROFILE_VERSION,
)
from ...neutralization.neutralization_evaluation_id import (
    neutralization_evaluation_id,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...rules.languages.python.analysis_profile_constants import (
    PYTHON_FILE_OPEN_SINK_TARGETS,
    PYTHON_FILESYSTEM_PATH_ANALYSIS_PROFILES,
)
from ...taint import ModuleTaint, TaintCompleteness
from .python_candidate_scope_is_self_contained import (
    python_candidate_scope_is_self_contained,
)


def build_python_candidate_file_open_neutralization(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: FilesystemPathContext,
) -> NeutralizationEvaluation:
    """Classify only tainted text inside a declared filesystem path."""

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
            "Candidate function is absent from path neutralization inputs.",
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
        not in PYTHON_FILESYSTEM_PATH_ANALYSIS_PROFILES
        or rule.cwe_id != "CWE-22"
        or candidate.sink_target_path not in PYTHON_FILE_OPEN_SINK_TARGETS
        or candidate.sink_argument_index != 0
    ):
        reasons.add("path_profile_does_not_support_rule")
    outcome = NeutralizationOutcome.UNKNOWN
    if not reasons:
        # The only conclusion available, and the reason is in the profile's
        # name: containment is a property of the resolved path, and nothing
        # this engine reads resolves one.
        outcome = NeutralizationOutcome.NOT_PRESENT
        reasons.add("no_recognized_path_neutralization")
    return NeutralizationEvaluation(
        neutralization_schema_version=NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
        evaluation_id=neutralization_evaluation_id(
            candidate,
            snapshot.sha256,
            context,
            PYTHON_FILE_OPEN_NEUTRALIZATION_PROFILE,
            PYTHON_FILE_OPEN_NEUTRALIZATION_PROFILE_VERSION,
        ),
        profile_id=PYTHON_FILE_OPEN_NEUTRALIZATION_PROFILE,
        profile_version=PYTHON_FILE_OPEN_NEUTRALIZATION_PROFILE_VERSION,
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        candidate_id=candidate.candidate_id,
        module_id=module.module_id,
        function_definition_id=candidate.function_definition_id,
        source_sha256=snapshot.sha256,
        context_id=context.context_id,
        context_version=context.context_version,
        context_sha256=analysis_context_sha256(context),
        context_kind=AnalysisContextKind.FILESYSTEM_PATH,
        shell_profile=None,
        sink_target_path=candidate.sink_target_path,
        sink_argument_index=candidate.sink_argument_index,
        sink_span=candidate.sink_span,
        outcome=outcome,
        evidence=(),
        reason_codes=tuple(sorted(reasons)),
        limitations=PYTHON_FILE_OPEN_NEUTRALIZATION_LIMITATIONS,
    )
