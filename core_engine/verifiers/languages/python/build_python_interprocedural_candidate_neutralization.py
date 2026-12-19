"""Build the first context-bound Python interprocedural CWE-78 neutralization slice."""

from tree_sitter import Node

from ....exceptions import NeutralizationAnalysisError
from ....parsers import ProjectModule
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...data_flow import DataFlowCompleteness, ModuleDataFlow
from ...interprocedural_multihop import MultiHopCompleteness
from ...interprocedural_neutralization.constants import (
    INTERPROCEDURAL_NEUTRALIZATION_LIMITATIONS,
    INTERPROCEDURAL_NEUTRALIZATION_PROFILE,
    INTERPROCEDURAL_NEUTRALIZATION_PROFILE_VERSION,
    INTERPROCEDURAL_NEUTRALIZATION_SCHEMA_VERSION,
)
from ...interprocedural_neutralization.interprocedural_neutralization_evaluation import (
    InterproceduralNeutralizationEvaluation,
)
from ...interprocedural_neutralization.interprocedural_neutralization_evaluation_id import (
    interprocedural_neutralization_evaluation_id,
)
from ...interprocedural_neutralization.validate_interprocedural_neutralization_evaluation import (
    validate_interprocedural_neutralization_evaluation,
)
from ...interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
    python_interprocedural_cwe78_shell_rule,
)
from ...neutralization import (
    CommandExecutionContext,
    NeutralizationEvidence,
    NeutralizationOutcome,
    ShellProfile,
    command_execution_context_sha256,
)
from ...neutralization.limits import MAX_NEUTRALIZATION_EVIDENCE
from ...neutralization.neutralization_evidence_order_key import (
    neutralization_evidence_order_key,
)
from .python_command_fragment_kind import PythonCommandFragmentKind
from .python_function_nodes import python_function_nodes
from .python_interprocedural_command_expression_analyzer import (
    PythonInterproceduralCommandExpressionAnalyzer,
)


def build_python_interprocedural_candidate_neutralization(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    result: InterproceduralRuleResult,
    candidate: InterproceduralRuleCandidate,
    context: CommandExecutionContext,
) -> InterproceduralNeutralizationEvaluation:
    """Classify only reviewed interprocedural shell-command neutralization semantics."""

    reasons: set[str] = set()
    evidence: tuple[NeutralizationEvidence, ...] = ()
    outcome = NeutralizationOutcome.UNKNOWN
    flow = candidate.evidence.multi_hop_flow

    if module.module_id != candidate.evidence.process_module_id:
        raise NeutralizationAnalysisError(
            "Supplied module does not own the candidate's terminal function.",
            f"Candidate: {candidate.candidate_id}.",
        )
    if snapshot.sha256 != candidate.evidence.process_source_sha256:
        raise NeutralizationAnalysisError(
            "Supplied snapshot does not match the candidate's terminal source.",
            f"Candidate: {candidate.candidate_id}.",
        )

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
        raise NeutralizationAnalysisError(
            "Candidate terminal function is absent from upstream neutralization inputs.",
            f"Candidate: {candidate.candidate_id}.",
        )
    function_graph = function_graphs[0]
    function_flow = function_flows[0]

    canonical_rule = python_interprocedural_cwe78_shell_rule()
    if flow.completeness is not MultiHopCompleteness.COMPLETE:
        reasons.add("upstream_multi_hop_flow_partial")
    if function_flow.completeness is not DataFlowCompleteness.COMPLETE:
        reasons.add("upstream_data_flow_partial")
    if not flow.terminal_seed_definition_ids and not flow.terminal_seed_spans:
        reasons.add("terminal_seed_provenance_missing")
    if (
        candidate.rule_id != canonical_rule.rule_id
        or candidate.rule_version != canonical_rule.rule_version
    ):
        reasons.add("neutralization_profile_does_not_support_rule")

    if not reasons:
        language = load_python_language()
        tree = parse_valid_python_tree(snapshot.content, snapshot.path, language)
        matching_functions = tuple(
            node
            for node in python_function_nodes(tree.root_node)
            if node.start_byte == function_graph.span.start_byte
            and node.end_byte == function_graph.span.end_byte
        )
        if len(matching_functions) != 1:
            raise NeutralizationAnalysisError(
                "Candidate terminal function has no unique Python syntax node.",
                f"Definition: {flow.sink_definition_id}.",
            )
        function_node = matching_functions[0]
        sink_calls: list[Node] = []
        body = function_node.child_by_field_name("body")
        if body is None:
            raise NeutralizationAnalysisError(
                "Pinned Python grammar omitted a function body."
            )
        pending = list(reversed(body.named_children))
        while pending:
            node = pending.pop()
            if node.type in {"function_definition", "class_definition", "lambda"}:
                continue
            if (
                node.type == "call"
                and node.start_byte == flow.sink_span.start_byte
                and node.end_byte == flow.sink_span.end_byte
            ):
                sink_calls.append(node)
            pending.extend(reversed(node.named_children))
        if len(sink_calls) != 1:
            reasons.add("sink_syntax_mapping_not_unique")
        else:
            sink_call = sink_calls[0]
            arguments = sink_call.child_by_field_name("arguments")
            if (
                arguments is None
                or flow.sink_argument_index >= len(arguments.named_children)
                or arguments.named_children[flow.sink_argument_index].type
                == "keyword_argument"
            ):
                reasons.add("sink_argument_syntax_not_supported")
            else:
                analysis = PythonInterproceduralCommandExpressionAnalyzer(
                    snapshot.content,
                    module,
                    function_node,
                    function_flow,
                    flow.sink_definition_id,
                    frozenset(flow.terminal_seed_definition_ids),
                    frozenset(flow.terminal_seed_spans),
                ).analyze(arguments.named_children[flow.sink_argument_index])
                reasons.update(analysis.unsupported_reasons)
                if not reasons:
                    evidence = tuple(
                        sorted(
                            {
                                item
                                for fragment in analysis.fragments
                                for item in fragment.evidence
                            },
                            key=neutralization_evidence_order_key,
                        )
                    )
                    if len(evidence) > MAX_NEUTRALIZATION_EVIDENCE:
                        evidence = ()
                        reasons.add("neutralization_evidence_budget_exceeded")
                    tainted_fragments = tuple(
                        fragment
                        for fragment in analysis.fragments
                        if fragment.kind
                        in {
                            PythonCommandFragmentKind.RAW_TAINT,
                            PythonCommandFragmentKind.SHLEX_QUOTED_TAINT,
                        }
                    )
                    raw_fragments = tuple(
                        fragment
                        for fragment in tainted_fragments
                        if fragment.kind is PythonCommandFragmentKind.RAW_TAINT
                    )
                    if reasons:
                        pass
                    elif not tainted_fragments:
                        reasons.add("candidate_source_not_recovered_from_expression")
                    elif raw_fragments:
                        if evidence:
                            outcome = NeutralizationOutcome.INEFFECTIVE_FOR_CONTEXT
                            reasons.add("tainted_fragment_remains_unneutralized")
                        else:
                            outcome = NeutralizationOutcome.NOT_PRESENT
                            reasons.add("no_recognized_neutralization")
                    elif context.shell_profile is ShellProfile.WINDOWS_CMD:
                        outcome = NeutralizationOutcome.UNKNOWN
                        reasons.add("shlex_quote_not_guaranteed_for_non_posix_shell")
                    elif len(tainted_fragments) != 1:
                        outcome = NeutralizationOutcome.UNKNOWN
                        reasons.add("multiple_quoted_taint_fragments_not_supported")
                    else:
                        outcome = NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT
                        reasons.add("all_seed_derived_taint_posix_quoted")
    if not reasons:
        raise NeutralizationAnalysisError(
            "Neutralization analysis produced no outcome or uncertainty."
        )
    evaluation = InterproceduralNeutralizationEvaluation(
        neutralization_schema_version=INTERPROCEDURAL_NEUTRALIZATION_SCHEMA_VERSION,
        evaluation_id=interprocedural_neutralization_evaluation_id(
            candidate,
            snapshot.sha256,
            context,
            INTERPROCEDURAL_NEUTRALIZATION_PROFILE,
            INTERPROCEDURAL_NEUTRALIZATION_PROFILE_VERSION,
        ),
        profile_id=INTERPROCEDURAL_NEUTRALIZATION_PROFILE,
        profile_version=INTERPROCEDURAL_NEUTRALIZATION_PROFILE_VERSION,
        rule_id=candidate.rule_id,
        rule_version=candidate.rule_version,
        candidate_id=candidate.candidate_id,
        module_id=module.module_id,
        function_definition_id=flow.sink_definition_id,
        source_sha256=snapshot.sha256,
        context_id=context.context_id,
        context_version=context.context_version,
        context_sha256=command_execution_context_sha256(context),
        shell_profile=context.shell_profile,
        sink_target_path=flow.sink_target_path,
        sink_argument_index=flow.sink_argument_index,
        sink_span=flow.sink_span,
        outcome=outcome,
        evidence=evidence,
        reason_codes=tuple(sorted(reasons)),
        limitations=INTERPROCEDURAL_NEUTRALIZATION_LIMITATIONS,
    )
    validate_interprocedural_neutralization_evaluation(
        evaluation, module, graph, data_flow, result, candidate, context
    )
    return evaluation
