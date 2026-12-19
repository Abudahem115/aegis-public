"""Build bounded Python CWE-89 cursor-execute neutralization semantics.

There is no SQL neutralizer to recognise, and that is the finding rather than
a gap. What makes a query safe is that the value never entered the statement
text: it went to the driver as a parameter and the placeholder stayed a
placeholder. A query written that way has **no taint in argument zero at all**,
so it never becomes a candidate and never reaches this slice.

Everything that does reach here has attacker-controlled text inside the
statement, and no function this models makes that safe again. Escaping a quote
by hand is not a neutralizer this recognises, and treating it as one is how a
tool reports a program as fixed because somebody doubled an apostrophe.

So the only conclusion this can reach is NOT_PRESENT, and it reaches it only
after proving the things that make the candidate mean what it says: the
profile, the CWE, the sink and its argument, and that the receiver was a name
this engine proved holds a cursor rather than any object with a method called
`execute`.
"""

from ....exceptions import NeutralizationAnalysisError
from ....parsers import ProjectModule
from ....parsers.languages.python.python_db_cursor_target import (
    PYTHON_DB_CURSOR_EXECUTE_TARGET,
)
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...contracts import VerificationExecutionStatus
from ...data_flow import DataFlowCompleteness, ModuleDataFlow
from ...neutralization import (
    AnalysisContextKind,
    NeutralizationEvaluation,
    NeutralizationOutcome,
    SqlExecutionContext,
    analysis_context_sha256,
)
from ...neutralization.constants import (
    NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
    PYTHON_SQL_EXECUTE_NEUTRALIZATION_LIMITATIONS,
    PYTHON_SQL_EXECUTE_NEUTRALIZATION_PROFILE,
    PYTHON_SQL_EXECUTE_NEUTRALIZATION_PROFILE_VERSION,
)
from ...neutralization.neutralization_evaluation_id import (
    neutralization_evaluation_id,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...rules.languages.python.analysis_profile_constants import (
    PYTHON_SQL_EXECUTION_ANALYSIS_PROFILES,
)
from ...taint import ModuleTaint, TaintCompleteness
from .python_candidate_scope_is_self_contained import (
    python_candidate_scope_is_self_contained,
)


def build_python_candidate_sql_neutralization(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: SqlExecutionContext,
) -> NeutralizationEvaluation:
    """Classify only tainted text inside a proven cursor's statement."""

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
            "Candidate function is absent from SQL neutralization inputs.",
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
        not in PYTHON_SQL_EXECUTION_ANALYSIS_PROFILES
        or rule.cwe_id != "CWE-89"
        or candidate.sink_target_path != PYTHON_DB_CURSOR_EXECUTE_TARGET
        or candidate.sink_argument_index != 0
    ):
        reasons.add("sql_profile_does_not_support_rule")
    outcome = NeutralizationOutcome.UNKNOWN
    if not reasons:
        # The only conclusion available. A parameterized query puts no taint in
        # argument zero and so is never a candidate; anything that is one has
        # attacker text inside the statement, and nothing modeled here makes
        # that safe again.
        outcome = NeutralizationOutcome.NOT_PRESENT
        reasons.add("no_recognized_sql_neutralization")
    return NeutralizationEvaluation(
        neutralization_schema_version=NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
        evaluation_id=neutralization_evaluation_id(
            candidate,
            snapshot.sha256,
            context,
            PYTHON_SQL_EXECUTE_NEUTRALIZATION_PROFILE,
            PYTHON_SQL_EXECUTE_NEUTRALIZATION_PROFILE_VERSION,
        ),
        profile_id=PYTHON_SQL_EXECUTE_NEUTRALIZATION_PROFILE,
        profile_version=PYTHON_SQL_EXECUTE_NEUTRALIZATION_PROFILE_VERSION,
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        candidate_id=candidate.candidate_id,
        module_id=module.module_id,
        function_definition_id=candidate.function_definition_id,
        source_sha256=snapshot.sha256,
        context_id=context.context_id,
        context_version=context.context_version,
        context_sha256=analysis_context_sha256(context),
        context_kind=AnalysisContextKind.SQL_EXECUTION,
        shell_profile=None,
        sink_target_path=candidate.sink_target_path,
        sink_argument_index=candidate.sink_argument_index,
        sink_span=candidate.sink_span,
        outcome=outcome,
        evidence=(),
        reason_codes=tuple(sorted(reasons)),
        limitations=PYTHON_SQL_EXECUTE_NEUTRALIZATION_LIMITATIONS,
    )
