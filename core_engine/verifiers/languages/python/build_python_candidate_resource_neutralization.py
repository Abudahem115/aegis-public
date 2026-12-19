"""Build bounded Python CWE-772 resource-release semantics.

The third slice that can reach EFFECTIVE_FOR_CONTEXT, and it can for the same
reason the other two can: releasing a resource is a real operation with a real
name. A shell has `shlex.quote`, a document has `html.escape`, a handle has
`close`.

The claim is narrow and the profile says how. "Released" here means a `close`
call on the same name somewhere in the function that acquired it -- not that it
is released on every path. A handle closed on the happy path and leaked when an
exception is raised satisfies this profile and does not satisfy a stricter one,
and reporting it as released without saying which profile was used would be the
kind of claim this project refuses to make silently.

Resource lifetimes that leave the function are not modelled either.
`return open(path)` has no plain-name binding for this parser to record. Passing
an already-bound name to `register(handle)` does not prove either transfer or
release, so the original binding remains a candidate unless this function also
contains the modeled `close`.

A bound resource the function returns -- `r = socket.socket(); return r` -- is
out of scope since profile 1.1.0, as the 2026-09-15 review required: the
outcome stays UNKNOWN with `resource_lifetime_after_return_is_not_modeled`, so
there is no finding and no claim that ownership transferred or that the
resource was released.
"""

from ....exceptions import NeutralizationAnalysisError
from ....parsers import ProjectModule, SourceSpan
from ....parsers.languages.python.python_resource_binding_target import (
    PYTHON_RESOURCE_BINDING_TARGET,
)
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...contracts import VerificationExecutionStatus
from ...data_flow import DataFlowCompleteness, ModuleDataFlow
from ...neutralization import (
    AnalysisContextKind,
    NeutralizationEvaluation,
    NeutralizationEvidence,
    NeutralizationMechanism,
    NeutralizationOutcome,
    ResourceLifetimeContext,
    analysis_context_sha256,
)
from ...neutralization.constants import (
    NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
    PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_LIMITATIONS,
    PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_PROFILE,
    PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_PROFILE_VERSION,
)
from ...neutralization.neutralization_evaluation_id import (
    neutralization_evaluation_id,
)
from ...neutralization.source_span_order_key import source_span_order_key
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...rules.languages.python.analysis_profile_constants import (
    PYTHON_RESOURCE_LIFETIME_ANALYSIS_PROFILES,
)
from ...taint import ModuleTaint, TaintCompleteness
from .python_candidate_scope_is_self_contained import (
    python_candidate_scope_is_self_contained,
)
from .python_resource_binding_name import python_resource_binding_name
from .python_resource_name_is_returned import python_resource_name_is_returned


def build_python_candidate_resource_neutralization(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: ResourceLifetimeContext,
) -> NeutralizationEvaluation:
    """Classify a bound resource as released in its own function, or not."""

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
            "Candidate function is absent from resource neutralization inputs.",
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
        not in PYTHON_RESOURCE_LIFETIME_ANALYSIS_PROFILES
        or rule.cwe_id != "CWE-772"
        or candidate.sink_target_path != PYTHON_RESOURCE_BINDING_TARGET
        or candidate.sink_argument_index != 0
    ):
        reasons.add("resource_profile_does_not_support_rule")
    evidence: tuple[NeutralizationEvidence, ...] = ()
    outcome = NeutralizationOutcome.UNKNOWN
    if not reasons:
        name = python_resource_binding_name(snapshot, candidate.sink_span)
        close_calls: list[SourceSpan] = sorted(
            (
                call.span
                for call in module.parsed_module.calls
                if name is not None
                and call.target_path == (name, "close")
                and call.scope.definition_id == candidate.function_definition_id
            ),
            key=source_span_order_key,
        )
        if not close_calls and name is not None and python_resource_name_is_returned(
            snapshot, candidate.sink_span, name
        ):
            # Out of scope, not released: later lifetime is not modeled here.
            reasons.add("resource_lifetime_after_return_is_not_modeled")
        elif not close_calls:
            outcome = NeutralizationOutcome.NOT_PRESENT
            reasons.add("no_recognized_resource_release")
        else:
            outcome = NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT
            reasons.add("resource_released_in_the_acquiring_function")
            evidence = (
                NeutralizationEvidence(
                    mechanism=NeutralizationMechanism.PYTHON_RESOURCE_CLOSE,
                    target_path=(name or "", "close"),
                    span=close_calls[0],
                    protected_source_spans=(candidate.source_span,),
                ),
            )
    return NeutralizationEvaluation(
        neutralization_schema_version=NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
        evaluation_id=neutralization_evaluation_id(
            candidate,
            snapshot.sha256,
            context,
            PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_PROFILE,
            PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_PROFILE_VERSION,
        ),
        profile_id=PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_PROFILE,
        profile_version=PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_PROFILE_VERSION,
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        candidate_id=candidate.candidate_id,
        module_id=module.module_id,
        function_definition_id=candidate.function_definition_id,
        source_sha256=snapshot.sha256,
        context_id=context.context_id,
        context_version=context.context_version,
        context_sha256=analysis_context_sha256(context),
        context_kind=AnalysisContextKind.RESOURCE_LIFETIME,
        shell_profile=None,
        sink_target_path=candidate.sink_target_path,
        sink_argument_index=candidate.sink_argument_index,
        sink_span=candidate.sink_span,
        outcome=outcome,
        evidence=evidence,
        reason_codes=tuple(sorted(reasons)),
        limitations=PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_LIMITATIONS,
    )
