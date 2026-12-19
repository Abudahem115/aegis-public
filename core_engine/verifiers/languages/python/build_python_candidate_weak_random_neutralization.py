"""Build bounded Python CWE-330 randomness-quality semantics.

There is no neutralizer, and here the reason is the cleanest of the four
families. A strong generator is not something applied to a weak value to make
it safe -- it is a different source. A program that calls `secrets.token_hex()`
puts no `random` value into the statement at all, so it never becomes a
candidate and never reaches this slice.

Nothing that could be applied afterwards helps either, and modelling one would
be worse than modelling none. Hashing a Mersenne Twister output does not add
entropy, slicing a `str()` of it does not, and concatenating two of them does
not: the state that produced the first produces the rest. Recording any of
those as neutralization would be this engine asserting unpredictability it
cannot have.

So the only conclusion is NOT_PRESENT, reached after proving the candidate
means what it says: the profile, the CWE, the canonical store sink, and its
argument.
"""

from ....exceptions import NeutralizationAnalysisError
from ....parsers import ProjectModule
from ....parsers.languages.python.python_module_state_store_target import (
    PYTHON_MODULE_STATE_STORE_TARGET,
)
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...contracts import VerificationExecutionStatus
from ...data_flow import DataFlowCompleteness, ModuleDataFlow
from ...neutralization import (
    AnalysisContextKind,
    NeutralizationEvaluation,
    NeutralizationOutcome,
    RandomnessQualityContext,
    analysis_context_sha256,
)
from ...neutralization.constants import (
    NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
    PYTHON_WEAK_RANDOM_NEUTRALIZATION_LIMITATIONS,
    PYTHON_WEAK_RANDOM_NEUTRALIZATION_PROFILE,
    PYTHON_WEAK_RANDOM_NEUTRALIZATION_PROFILE_VERSION,
)
from ...neutralization.neutralization_evaluation_id import (
    neutralization_evaluation_id,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...rules.languages.python.analysis_profile_constants import (
    PYTHON_RANDOMNESS_QUALITY_ANALYSIS_PROFILES,
)
from ...taint import ModuleTaint, TaintCompleteness
from .python_candidate_scope_is_self_contained import (
    python_candidate_scope_is_self_contained,
)


def build_python_candidate_weak_random_neutralization(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: RandomnessQualityContext,
) -> NeutralizationEvaluation:
    """Classify only a weak generator value stored in module state."""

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
            "Candidate function is absent from randomness neutralization inputs.",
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
        not in PYTHON_RANDOMNESS_QUALITY_ANALYSIS_PROFILES
        or rule.cwe_id != "CWE-330"
        or candidate.sink_target_path != PYTHON_MODULE_STATE_STORE_TARGET
        or candidate.sink_argument_index != 0
    ):
        reasons.add("randomness_profile_does_not_support_rule")
    outcome = NeutralizationOutcome.UNKNOWN
    if not reasons:
        # The only conclusion available. Nothing applied to a Mersenne Twister
        # output adds entropy to it, and a program that wanted entropy would
        # have called a different function.
        outcome = NeutralizationOutcome.NOT_PRESENT
        reasons.add("no_recognized_randomness_neutralization")
    return NeutralizationEvaluation(
        neutralization_schema_version=NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
        evaluation_id=neutralization_evaluation_id(
            candidate,
            snapshot.sha256,
            context,
            PYTHON_WEAK_RANDOM_NEUTRALIZATION_PROFILE,
            PYTHON_WEAK_RANDOM_NEUTRALIZATION_PROFILE_VERSION,
        ),
        profile_id=PYTHON_WEAK_RANDOM_NEUTRALIZATION_PROFILE,
        profile_version=PYTHON_WEAK_RANDOM_NEUTRALIZATION_PROFILE_VERSION,
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        candidate_id=candidate.candidate_id,
        module_id=module.module_id,
        function_definition_id=candidate.function_definition_id,
        source_sha256=snapshot.sha256,
        context_id=context.context_id,
        context_version=context.context_version,
        context_sha256=analysis_context_sha256(context),
        context_kind=AnalysisContextKind.RANDOMNESS_QUALITY,
        shell_profile=None,
        sink_target_path=candidate.sink_target_path,
        sink_argument_index=candidate.sink_argument_index,
        sink_span=candidate.sink_span,
        outcome=outcome,
        evidence=(),
        reason_codes=tuple(sorted(reasons)),
        limitations=PYTHON_WEAK_RANDOM_NEUTRALIZATION_LIMITATIONS,
    )
