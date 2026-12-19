"""Build bounded Python CWE-79 response-body neutralization semantics.

This is the second slice that can reach EFFECTIVE_FOR_CONTEXT, and the reason
it can is that escaping is a real operation with a real name. A shell has
`shlex.quote`; a document has `html.escape`. Neither says anything about the
other, and that is why the claim is bound to a context rather than made in
general.

The claim is narrow twice over. It is about element text only -- a value
escaped for text is not escaped inside an unquoted attribute or a `<script>`
body -- and it is about three named library functions. A project's own helper
is not recognised, because a name is not a proof and reading the body is a
different analysis than this one.

Everything else is NOT_PRESENT, which is not "unsafe" but "no neutralization
this profile models is present". The taint analysis has already refused every
flow it could not follow.
"""

from ....exceptions import NeutralizationAnalysisError
from ....parsers import ProjectModule, SourceSpan
from ....parsers.languages.python.python_http_response_return_target import (
    PYTHON_HTTP_RESPONSE_RETURN_TARGET,
)
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...contracts import VerificationExecutionStatus
from ...data_flow import DataFlowCompleteness, ModuleDataFlow
from ...neutralization import (
    AnalysisContextKind,
    HtmlOutputContext,
    NeutralizationEvaluation,
    NeutralizationEvidence,
    NeutralizationMechanism,
    NeutralizationOutcome,
    analysis_context_sha256,
)
from ...neutralization.constants import (
    NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
    PYTHON_HTML_RESPONSE_NEUTRALIZATION_LIMITATIONS,
    PYTHON_HTML_RESPONSE_NEUTRALIZATION_PROFILE,
    PYTHON_HTML_RESPONSE_NEUTRALIZATION_PROFILE_VERSION,
)
from ...neutralization.neutralization_evaluation_id import (
    neutralization_evaluation_id,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...rules.languages.python.analysis_profile_constants import (
    PYTHON_HTML_ESCAPE_TARGETS,
    PYTHON_HTML_OUTPUT_ANALYSIS_PROFILES,
    PYTHON_HTML_RESPONSE_HELPER_TARGETS,
)
from ...taint import ModuleTaint, TaintCompleteness
from .python_candidate_chain_call_span import python_candidate_chain_call_span
from .python_candidate_scope_is_self_contained import (
    python_candidate_scope_is_self_contained,
)


def build_python_candidate_html_neutralization(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: HtmlOutputContext,
) -> NeutralizationEvaluation:
    """Classify a returned value as escaped for element text, or not."""

    reasons: set[str] = set()
    function_graphs = tuple(
        value
        for value in graph.functions
        if value.definition_id == candidate.function_definition_id
    )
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
    if (
        len(function_graphs) != 1
        or len(function_flows) != 1
        or len(function_taints) != 1
    ):
        raise NeutralizationAnalysisError(
            "Candidate function is absent from HTML neutralization inputs.",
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
        not in PYTHON_HTML_OUTPUT_ANALYSIS_PROFILES
        or rule.cwe_id != "CWE-79"
        or candidate.sink_target_path != PYTHON_HTTP_RESPONSE_RETURN_TARGET
        or candidate.sink_argument_index != 0
    ):
        reasons.add("html_profile_does_not_support_rule")
    evidence: tuple[NeutralizationEvidence, ...] = ()
    outcome = NeutralizationOutcome.UNKNOWN
    escape_calls: dict[SourceSpan, tuple[str, ...]] = {}
    definition_spans: frozenset[SourceSpan] = frozenset()
    if not reasons:
        escape_calls = {
            call.span: call.target_path
            for call in module.parsed_module.calls
            if call.target_path in PYTHON_HTML_ESCAPE_TARGETS
            and call.scope.definition_id == candidate.function_definition_id
        }
        helper_calls = frozenset(
            call.span
            for call in module.parsed_module.calls
            if call.target_path in PYTHON_HTML_RESPONSE_HELPER_TARGETS
            and call.scope.definition_id == candidate.function_definition_id
        )
        definition_spans = frozenset(
            definition.span
            for definition in function_flows[0].definitions
            if definition.definition_id in candidate.evidence_definition_ids
        )
        # A value handed to a response helper is somewhere in the response,
        # and this engine cannot say where. The OWASP samples that do it put
        # the value in a header, which is not a markup context at all -- so
        # the honest answer is that the placement is unknown, not that the
        # body contains it.
        if python_candidate_chain_call_span(
            snapshot,
            function_graphs[0].span,
            definition_spans,
            helper_calls,
        ) is not None:
            reasons.add("response_helper_placement_not_modeled")
    if not reasons:
        escaped_span = python_candidate_chain_call_span(
            snapshot,
            function_graphs[0].span,
            definition_spans,
            frozenset(escape_calls),
        )
        if escaped_span is None:
            outcome = NeutralizationOutcome.NOT_PRESENT
            reasons.add("no_recognized_markup_neutralization")
        else:
            outcome = NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT
            reasons.add("candidate_value_escaped_for_element_text")
            evidence = (
                NeutralizationEvidence(
                    mechanism=NeutralizationMechanism.PYTHON_HTML_ESCAPE,
                    target_path=escape_calls[escaped_span],
                    span=escaped_span,
                    protected_source_spans=(candidate.source_span,),
                ),
            )
    return NeutralizationEvaluation(
        neutralization_schema_version=NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
        evaluation_id=neutralization_evaluation_id(
            candidate,
            snapshot.sha256,
            context,
            PYTHON_HTML_RESPONSE_NEUTRALIZATION_PROFILE,
            PYTHON_HTML_RESPONSE_NEUTRALIZATION_PROFILE_VERSION,
        ),
        profile_id=PYTHON_HTML_RESPONSE_NEUTRALIZATION_PROFILE,
        profile_version=PYTHON_HTML_RESPONSE_NEUTRALIZATION_PROFILE_VERSION,
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        candidate_id=candidate.candidate_id,
        module_id=module.module_id,
        function_definition_id=candidate.function_definition_id,
        source_sha256=snapshot.sha256,
        context_id=context.context_id,
        context_version=context.context_version,
        context_sha256=analysis_context_sha256(context),
        context_kind=AnalysisContextKind.HTML_OUTPUT,
        shell_profile=None,
        sink_target_path=candidate.sink_target_path,
        sink_argument_index=candidate.sink_argument_index,
        sink_span=candidate.sink_span,
        outcome=outcome,
        evidence=evidence,
        reason_codes=tuple(sorted(reasons)),
        limitations=PYTHON_HTML_RESPONSE_NEUTRALIZATION_LIMITATIONS,
    )

