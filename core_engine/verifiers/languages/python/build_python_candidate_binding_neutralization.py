"""Build bounded Python CWE-457 definedness semantics.

The fourth slice that can reach EFFECTIVE_FOR_CONTEXT, and the only one that
does not need a mechanism to do it. A shell has `shlex.quote`, a document has
`html.escape`, a handle has `close` -- a name has nothing. What clears a
candidate here is not an operation somebody wrote but a property of the
function's control-flow graph: every path that reaches this read passes through
a binding of the name.

That property is already computed. `append_python_unbound_definitions` seeds an
entry-unbound definition for every non-parameter local, and the reaching-
definitions solver carries it to exactly the reads a path can reach without
binding the name. So this slice asks one question of an answer the data-flow
layer already produced, and the whole of its work is asking it about the right
use.

The profile is part of the claim. "Bound on every path" means every path of the
*modeled* graph, and this engine's CFG treats a `try` body as always
completing -- so `v` assigned in a `try` and read after it is cleared here and
would not be under a graph that modeled the exception edge. That is a false
negative, it is named in the limitations, and it fails in the safe direction:
the slice clears rather than reports.
"""

from ....exceptions import NeutralizationAnalysisError
from ....parsers import ProjectModule
from ....parsers.languages.python.python_local_read_target import (
    PYTHON_LOCAL_READ_TARGET,
)
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...contracts import VerificationExecutionStatus
from ...data_flow import DataFlowCompleteness, DefinitionKind, ModuleDataFlow
from ...neutralization import (
    AnalysisContextKind,
    NeutralizationEvaluation,
    NeutralizationEvidence,
    NeutralizationOutcome,
    VariableBindingContext,
    analysis_context_sha256,
)
from ...neutralization.constants import (
    NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
    PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_LIMITATIONS,
    PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_PROFILE,
    PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_PROFILE_VERSION,
)
from ...neutralization.neutralization_evaluation_id import (
    neutralization_evaluation_id,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...rules.languages.python.analysis_profile_constants import (
    PYTHON_VARIABLE_BINDING_ANALYSIS_PROFILES,
)
from ...taint import ModuleTaint, TaintCompleteness
from .python_candidate_scope_is_self_contained import (
    python_candidate_scope_is_self_contained,
)


def build_python_candidate_binding_neutralization(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: VariableBindingContext,
) -> NeutralizationEvaluation:
    """Classify a read as bound on every modeled path, or not."""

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
            "Candidate function is absent from binding neutralization inputs.",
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
        not in PYTHON_VARIABLE_BINDING_ANALYSIS_PROFILES
        or rule.cwe_id != "CWE-457"
        or candidate.sink_target_path != PYTHON_LOCAL_READ_TARGET
        or candidate.sink_argument_index != 0
    ):
        reasons.add("binding_profile_does_not_support_rule")
    evidence: tuple[NeutralizationEvidence, ...] = ()
    outcome = NeutralizationOutcome.UNKNOWN
    if not reasons:
        flow = function_flows[0]
        # The candidate names the read by its span. The use recorded at that
        # span is the one whose reaching definitions decide this, and a read
        # the data-flow layer never recorded as a use is not a read this
        # profile can speak about.
        use_ids = frozenset(
            use.use_id for use in flow.uses if use.span == candidate.sink_span
        )
        unbound_ids = frozenset(
            definition.definition_id
            for definition in flow.definitions
            if definition.kind is DefinitionKind.UNBOUND
        )
        unbound_reaches = any(
            relation.use_id in use_ids and relation.definition_id in unbound_ids
            for relation in flow.reaching_definitions
        )
        if not use_ids:
            reasons.add("read_is_not_a_recorded_local_use")
        elif unbound_reaches:
            outcome = NeutralizationOutcome.NOT_PRESENT
            reasons.add("entry_unbound_definition_reaches_the_read")
        else:
            outcome = NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT
            reasons.add("every_modeled_path_binds_the_name_first")
    return NeutralizationEvaluation(
        neutralization_schema_version=NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
        evaluation_id=neutralization_evaluation_id(
            candidate,
            snapshot.sha256,
            context,
            PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_PROFILE,
            PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_PROFILE_VERSION,
        ),
        profile_id=PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_PROFILE,
        profile_version=PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_PROFILE_VERSION,
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        candidate_id=candidate.candidate_id,
        module_id=module.module_id,
        function_definition_id=candidate.function_definition_id,
        source_sha256=snapshot.sha256,
        context_id=context.context_id,
        context_version=context.context_version,
        context_sha256=analysis_context_sha256(context),
        context_kind=AnalysisContextKind.VARIABLE_BINDING,
        shell_profile=None,
        sink_target_path=candidate.sink_target_path,
        sink_argument_index=candidate.sink_argument_index,
        sink_span=candidate.sink_span,
        outcome=outcome,
        evidence=evidence,
        reason_codes=tuple(sorted(reasons)),
        limitations=PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_LIMITATIONS,
    )
