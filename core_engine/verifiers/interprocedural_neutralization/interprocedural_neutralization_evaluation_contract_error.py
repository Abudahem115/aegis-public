"""Fail-closed validation for context-bound interprocedural neutralization results."""

import re

from ...parsers import (
    CallExecutionKind,
    CallReference,
    ProjectModule,
    ScopeOwnershipKind,
    SourceSpan,
)
from ...parsers.source_span_is_within import source_span_is_within
from ..cfg import ModuleCFG
from ..cfg.module_cfg_contract_error import module_cfg_contract_error
from ..data_flow import ModuleDataFlow
from ..data_flow.module_data_flow_contract_error import module_data_flow_contract_error
from ..interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
)
from ..neutralization import (
    CommandExecutionContext,
    NeutralizationEvidence,
    NeutralizationMechanism,
    NeutralizationOutcome,
    ShellProfile,
    command_execution_context_contract_error,
    command_execution_context_sha256,
)
from ..neutralization.limits import (
    MAX_NEUTRALIZATION_EVIDENCE,
    MAX_NEUTRALIZATION_PROTECTED_SOURCE_SPANS,
    MAX_NEUTRALIZATION_REASON_CODES,
    MAX_NEUTRALIZATION_TEXT_LENGTH,
)
from ..neutralization.neutralization_evidence_order_key import (
    neutralization_evidence_order_key,
)
from ..neutralization.source_span_order_key import source_span_order_key
from .constants import (
    INTERPROCEDURAL_NEUTRALIZATION_LIMITATIONS,
    INTERPROCEDURAL_NEUTRALIZATION_PROFILE,
    INTERPROCEDURAL_NEUTRALIZATION_PROFILE_VERSION,
    INTERPROCEDURAL_NEUTRALIZATION_SCHEMA_VERSION,
)
from .interprocedural_neutralization_evaluation import (
    InterproceduralNeutralizationEvaluation,
)
from .interprocedural_neutralization_evaluation_id import (
    interprocedural_neutralization_evaluation_id,
)


def interprocedural_neutralization_evaluation_contract_error(
    evaluation: object,
    module: object,
    graph: object,
    data_flow: object,
    result: object,
    candidate: object,
    context: object,
) -> str | None:
    """Return the first result, provenance, or semantic contract violation."""

    if not isinstance(evaluation, InterproceduralNeutralizationEvaluation):
        return (
            f"Expected InterproceduralNeutralizationEvaluation, "
            f"got {type(evaluation).__name__}."
        )
    if not isinstance(module, ProjectModule):
        return f"Expected ProjectModule, got {type(module).__name__}."
    if not isinstance(graph, ModuleCFG):
        return f"Expected ModuleCFG, got {type(graph).__name__}."
    if not isinstance(data_flow, ModuleDataFlow):
        return f"Expected ModuleDataFlow, got {type(data_flow).__name__}."
    if not isinstance(result, InterproceduralRuleResult):
        return f"Expected InterproceduralRuleResult, got {type(result).__name__}."
    if not isinstance(candidate, InterproceduralRuleCandidate):
        return f"Expected InterproceduralRuleCandidate, got {type(candidate).__name__}."
    if not isinstance(context, CommandExecutionContext):
        return f"Expected CommandExecutionContext, got {type(context).__name__}."
    context_error = command_execution_context_contract_error(context)
    if context_error is not None:
        return f"Supplied command context is invalid: {context_error}"
    graph_error = module_cfg_contract_error(graph)
    if graph_error is not None:
        return f"Supplied ModuleCFG is invalid: {graph_error}"
    data_flow_error = module_data_flow_contract_error(data_flow, graph)
    if data_flow_error is not None:
        return f"Supplied ModuleDataFlow is invalid: {data_flow_error}"

    flow = candidate.evidence.multi_hop_flow
    function_graphs = tuple(
        value
        for value in graph.functions
        if value.definition_id == flow.sink_definition_id
    )
    function_flows = tuple(
        value
        for value in data_flow.functions
        if value.definition_id == flow.sink_definition_id
    )
    if len(function_graphs) != 1 or len(function_flows) != 1:
        return "Candidate terminal function must exist exactly once upstream."
    function_graph = function_graphs[0]
    function_flow = function_flows[0]

    if (
        evaluation.neutralization_schema_version
        != INTERPROCEDURAL_NEUTRALIZATION_SCHEMA_VERSION
        or evaluation.profile_id != INTERPROCEDURAL_NEUTRALIZATION_PROFILE
        or evaluation.profile_version != INTERPROCEDURAL_NEUTRALIZATION_PROFILE_VERSION
        or evaluation.evaluation_id
        != interprocedural_neutralization_evaluation_id(
            candidate,
            graph.source_sha256,
            context,
            INTERPROCEDURAL_NEUTRALIZATION_PROFILE,
            INTERPROCEDURAL_NEUTRALIZATION_PROFILE_VERSION,
        )
        or evaluation.rule_id != candidate.rule_id
        or evaluation.rule_version != candidate.rule_version
        or evaluation.candidate_id != candidate.candidate_id
        or candidate not in result.candidates
        or evaluation.module_id != candidate.evidence.process_module_id
        or evaluation.function_definition_id != flow.sink_definition_id
        or not isinstance(evaluation.source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", evaluation.source_sha256) is None
        or evaluation.source_sha256 != graph.source_sha256
        or evaluation.source_sha256 != data_flow.source_sha256
        or evaluation.source_sha256 != candidate.evidence.process_source_sha256
    ):
        return "Neutralization identity, profile, or source provenance is malformed."
    if (
        evaluation.context_id != context.context_id
        or evaluation.context_version != context.context_version
        or evaluation.context_sha256 != command_execution_context_sha256(context)
        or not isinstance(evaluation.shell_profile, ShellProfile)
        or evaluation.shell_profile is not context.shell_profile
    ):
        return "Neutralization command-context provenance is malformed."
    if (
        evaluation.sink_target_path != flow.sink_target_path
        or evaluation.sink_argument_index != flow.sink_argument_index
        or evaluation.sink_span != flow.sink_span
        or not isinstance(evaluation.sink_span, SourceSpan)
        or not source_span_is_within(evaluation.sink_span, function_graph.span)
        or not isinstance(evaluation.outcome, NeutralizationOutcome)
        or evaluation.limitations != INTERPROCEDURAL_NEUTRALIZATION_LIMITATIONS
    ):
        return "Neutralization sink, outcome, or limitations are malformed."
    if (
        not isinstance(evaluation.reason_codes, tuple)
        or not evaluation.reason_codes
        or len(evaluation.reason_codes) > MAX_NEUTRALIZATION_REASON_CODES
        or any(
            not isinstance(value, str)
            or re.fullmatch(r"[a-z0-9_]+", value) is None
            or len(value) > MAX_NEUTRALIZATION_TEXT_LENGTH
            for value in evaluation.reason_codes
        )
        or evaluation.reason_codes != tuple(sorted(set(evaluation.reason_codes)))
    ):
        return "Neutralization reason codes must be bounded, unique, and ordered."
    if (
        not isinstance(evaluation.evidence, tuple)
        or len(evaluation.evidence) > MAX_NEUTRALIZATION_EVIDENCE
        or any(
            not isinstance(value, NeutralizationEvidence)
            for value in evaluation.evidence
        )
    ):
        return "Neutralization evidence must be a bounded tuple of contract values."

    uses_by_span = {use.span: use for use in function_flow.uses}
    reaching_by_use: dict[str, set[str]] = {}
    for relation in function_flow.reaching_definitions:
        reaching_by_use.setdefault(relation.use_id, set()).add(relation.definition_id)
    calls_by_span: dict[SourceSpan, list[CallReference]] = {}
    for call in module.parsed_module.calls:
        calls_by_span.setdefault(call.span, []).append(call)

    protected_span_count = 0
    for evidence in evaluation.evidence:
        if (
            not isinstance(evidence.mechanism, NeutralizationMechanism)
            or evidence.mechanism is not NeutralizationMechanism.PYTHON_SHLEX_QUOTE
            or not isinstance(evidence.target_path, tuple)
            or evidence.target_path != ("shlex", "quote")
            or not isinstance(evidence.span, SourceSpan)
            or not source_span_is_within(evidence.span, function_graph.span)
            or not isinstance(evidence.protected_source_spans, tuple)
            or not evidence.protected_source_spans
            or any(
                not source_span_is_within(value, function_graph.span)
                for value in evidence.protected_source_spans
            )
        ):
            return "Neutralization evidence contains malformed copied values."
        if evidence.protected_source_spans != tuple(
            sorted(set(evidence.protected_source_spans), key=source_span_order_key)
        ):
            return "Protected source spans must be unique and explicitly ordered."
        protected_span_count += len(evidence.protected_source_spans)
        if protected_span_count > MAX_NEUTRALIZATION_PROTECTED_SOURCE_SPANS:
            return "Neutralization protected-source budget was exceeded."
        mechanism_calls = tuple(
            call
            for call in calls_by_span.get(evidence.span, ())
            if call.target_path == ("shlex", "quote")
            and call.execution_kind is CallExecutionKind.RUNTIME
            and call.scope.kind is ScopeOwnershipKind.DEFINITION
            and call.scope.definition_id == flow.sink_definition_id
        )
        if len(mechanism_calls) != 1:
            return "Neutralization evidence contains malformed mechanism provenance."
        for protected_span in evidence.protected_source_spans:
            if protected_span in flow.terminal_seed_spans:
                continue
            use = uses_by_span.get(protected_span)
            if use is None:
                return "Neutralization protected span has no local use fact."
            reaching = reaching_by_use.get(use.use_id, set())
            if reaching != set(flow.terminal_seed_definition_ids):
                return (
                    "Neutralization protected span does not resolve to the "
                    "candidate's terminal seed."
                )
    if evaluation.evidence != tuple(
        sorted(set(evaluation.evidence), key=neutralization_evidence_order_key)
    ):
        return "Neutralization evidence must be unique and explicitly ordered."
    if evaluation.outcome is NeutralizationOutcome.NOT_PRESENT and evaluation.evidence:
        return "NOT_PRESENT cannot contain recognized neutralization evidence."
    expected_reason_by_outcome = {
        NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT: (
            "all_seed_derived_taint_posix_quoted",
        ),
        NeutralizationOutcome.NOT_PRESENT: ("no_recognized_neutralization",),
        NeutralizationOutcome.INEFFECTIVE_FOR_CONTEXT: (
            "tainted_fragment_remains_unneutralized",
        ),
    }
    expected_reason = expected_reason_by_outcome.get(evaluation.outcome)
    if expected_reason is not None and evaluation.reason_codes != expected_reason:
        return "Decided neutralization outcome does not match its exact reason code."
    if (
        evaluation.outcome is NeutralizationOutcome.INEFFECTIVE_FOR_CONTEXT
        and not evaluation.evidence
    ):
        return "INEFFECTIVE_FOR_CONTEXT requires recognized mechanism evidence."
    if evaluation.outcome is NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT and (
        context.shell_profile is not ShellProfile.POSIX_SH
        or len(evaluation.evidence) != 1
    ):
        return "Effective neutralization lacks POSIX context or unique evidence."
    return None
