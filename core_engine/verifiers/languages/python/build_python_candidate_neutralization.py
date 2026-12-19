"""Build the first context-bound Python CWE-78 neutralization slice."""

import re

from tree_sitter import Node

from ....exceptions import NeutralizationAnalysisError
from ....parsers import ProjectModule
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...contracts import VerificationExecutionStatus
from ...data_flow import DataFlowCompleteness, ModuleDataFlow
from ...neutralization import (
    AnalysisContextKind,
    CommandExecutionContext,
    NeutralizationEvaluation,
    NeutralizationOutcome,
    ShellProfile,
    analysis_context_sha256,
)
from ...neutralization.constants import (
    NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
    PYTHON_OS_SYSTEM_NEUTRALIZATION_LIMITATIONS,
    PYTHON_OS_SYSTEM_NEUTRALIZATION_PROFILE,
    PYTHON_OS_SYSTEM_NEUTRALIZATION_PROFILE_VERSION,
)
from ...neutralization.limits import MAX_NEUTRALIZATION_EVIDENCE
from ...neutralization.neutralization_evaluation_id import (
    neutralization_evaluation_id,
)
from ...neutralization.neutralization_evidence_order_key import (
    neutralization_evidence_order_key,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...rules.languages.python.analysis_profile_constants import (
    PYTHON_COMMAND_EXECUTION_ANALYSIS_PROFILES,
    PYTHON_SUBPROCESS_SHELL_ANALYSIS_PROFILES,
    PYTHON_SUBPROCESS_SHELL_SINK_TARGETS,
)
from ...taint import ModuleTaint, TaintCompleteness
from .python_builtin_name_is_trusted import python_builtin_name_is_trusted
from .python_candidate_scope_is_self_contained import (
    python_candidate_scope_is_self_contained,
)
from .python_command_expression_analyzer import PythonCommandExpressionAnalyzer
from .python_command_fragment_kind import PythonCommandFragmentKind
from .python_function_nodes import python_function_nodes
from .python_os_system_target_is_trusted import python_os_system_target_is_trusted
from .python_subprocess_argv_command_span import (
    python_subprocess_argv_command_span,
)
from .python_subprocess_shell_command_span import (
    python_subprocess_shell_command_span,
)
from .python_subprocess_target_is_trusted import python_subprocess_target_is_trusted


def build_python_candidate_neutralization(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: CommandExecutionContext,
) -> NeutralizationEvaluation:
    """Classify only reviewed os.system command-string neutralization semantics."""

    reasons: set[str] = set()
    evidence = ()
    outcome = NeutralizationOutcome.UNKNOWN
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
            "Candidate function is absent from upstream neutralization inputs.",
            f"Candidate: {candidate.candidate_id}.",
        )
    function_flow = function_flows[0]
    function_taint = function_taints[0]
    # A candidate is refused for its own function being partial, not for a
    # different one. Every OWASP route is a handler nested inside
    # `def init(app):`, and it was `init` that was partial -- for containing
    # the handler.
    self_contained = python_candidate_scope_is_self_contained(
        graph, data_flow, module_taint, candidate
    )
    if (
        rule_result.execution_status is not VerificationExecutionStatus.COMPLETE
        and not self_contained
    ):
        reasons.add("upstream_rule_result_partial")
    if function_flow.completeness is not DataFlowCompleteness.COMPLETE:
        reasons.add("upstream_data_flow_partial")
    if function_taint.completeness is not TaintCompleteness.COMPLETE:
        reasons.add("upstream_taint_partial")
    # Gated on the profile, not the rule id. The frozen os.system rule and the
    # request-source one name the same sink and the same command grammar; what
    # differs is the source family, which this slice does not read. Listing
    # rule ids here would have to be edited for every rule that reuses the
    # profile, and would say the profile supports a rule it does not.
    profile = (rule.analysis_profile_id, rule.analysis_profile_version)
    subprocess_profile = profile in PYTHON_SUBPROCESS_SHELL_ANALYSIS_PROFILES
    subprocess_command_span = None
    if rule.cwe_id != "CWE-78" or candidate.sink_argument_index != 0:
        reasons.add("neutralization_profile_does_not_support_rule")
    elif subprocess_profile:
        if candidate.sink_target_path not in PYTHON_SUBPROCESS_SHELL_SINK_TARGETS:
            reasons.add("neutralization_profile_does_not_support_rule")
    elif (
        profile not in PYTHON_COMMAND_EXECUTION_ANALYSIS_PROFILES
        or candidate.sink_target_path != ("os", "system")
    ):
        reasons.add("neutralization_profile_does_not_support_rule")
    if not python_builtin_name_is_trusted(
        module,
        candidate.function_definition_id,
        "input",
    ):
        reasons.add("builtin_source_identity_not_proven")
    if subprocess_profile:
        if not python_subprocess_target_is_trusted(
            module,
            candidate.function_definition_id,
        ):
            reasons.add("subprocess_sink_identity_not_proven")
        # `os.system` always hands its argument to a shell; a subprocess call
        # does so with `shell=True`, or by making a shell the executable and
        # the command line one of its arguments. Reading any other argv as a
        # command line would report a shell injection into a call that never
        # reaches a shell, so an unsettled call stops here rather than being
        # guessed at.
        subprocess_command_span = python_subprocess_shell_command_span(
            snapshot.content, snapshot.path, candidate.sink_span
        ) or python_subprocess_argv_command_span(
            snapshot.content, snapshot.path, candidate.sink_span
        )
        if subprocess_command_span is None:
            reasons.add("subprocess_shell_command_not_established")
    elif not python_os_system_target_is_trusted(
        module,
        candidate.function_definition_id,
    ):
        reasons.add("os_system_sink_identity_not_proven")
    if not reasons:
        language = load_python_language()
        tree = parse_valid_python_tree(snapshot.content, snapshot.path, language)
        matching_functions = tuple(
            node
            for node in python_function_nodes(tree.root_node)
            if node.start_byte == function_graphs[0].span.start_byte
            and node.end_byte == function_graphs[0].span.end_byte
        )
        if len(matching_functions) != 1:
            raise NeutralizationAnalysisError(
                "Candidate function has no unique Python syntax node.",
                f"Definition: {candidate.function_definition_id}.",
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
                and node.start_byte == candidate.sink_span.start_byte
                and node.end_byte == candidate.sink_span.end_byte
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
                or candidate.sink_argument_index >= len(arguments.named_children)
                or arguments.named_children[candidate.sink_argument_index].type
                == "keyword_argument"
            ):
                reasons.add("sink_argument_syntax_not_supported")
            else:
                # For a subprocess call the command line is not always the sink
                # argument: with an argv it is one element of it, written in an
                # `append` several statements earlier. The span settled above is
                # the authority on which expression is the command.
                command_node = arguments.named_children[
                    candidate.sink_argument_index
                ]
                if subprocess_command_span is not None:
                    located = tree.root_node.descendant_for_byte_range(
                        subprocess_command_span.start_byte,
                        subprocess_command_span.end_byte,
                    )
                    if located is None or (
                        source_span_from_node(located) != subprocess_command_span
                    ):
                        reasons.add("subprocess_command_syntax_not_unique")
                        located = None
                    command_node = located
                if command_node is None:
                    analysis = None
                else:
                    analysis = PythonCommandExpressionAnalyzer(
                        snapshot.content,
                        module,
                        function_node,
                        function_flow,
                        rule,
                        candidate,
                    ).analyze(command_node)
                if analysis is not None:
                    reasons.update(analysis.unsupported_reasons)
                if analysis is not None and not reasons:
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
                    elif any(
                        fragment.kind
                        is PythonCommandFragmentKind.STATIC_TEXT_UNKNOWN
                        for fragment in analysis.fragments
                    ):
                        # Everything below compares the command text against a
                        # reviewed template. A fragment that came from a branch
                        # join knows text is there and not what it says, and
                        # the suffix check in particular would read it as the
                        # empty string and pass a command it never saw.
                        outcome = NeutralizationOutcome.UNKNOWN
                        reasons.add("static_command_text_not_unique")
                    else:
                        static_prefix_parts: list[str] = []
                        for fragment in analysis.fragments:
                            if (
                                fragment.kind
                                is not PythonCommandFragmentKind.STATIC_TEXT
                            ):
                                break
                            if fragment.static_text is None:
                                raise NeutralizationAnalysisError(
                                    "Static command fragment omitted copied text."
                                )
                            static_prefix_parts.append(fragment.static_text)
                        static_prefix = "".join(static_prefix_parts)
                        quoted_index = next(
                            index
                            for index, fragment in enumerate(analysis.fragments)
                            if fragment.kind
                            is PythonCommandFragmentKind.SHLEX_QUOTED_TAINT
                        )
                        static_suffix = "".join(
                            fragment.static_text or ""
                            for fragment in analysis.fragments[quoted_index + 1 :]
                        )
                        fixed_command_pattern = (
                            r"[ \t]*[A-Za-z0-9_./-]+[ \t]+"
                            r"[A-Za-z0-9_./:=,@%+ \t-]*"
                        )
                        reviewed_command_pattern = r"[ \t]*/bin/ls[ \t]+-l[ \t]+"
                        if not static_prefix.strip():
                            outcome = NeutralizationOutcome.UNKNOWN
                            reasons.add("command_selection_policy_not_established")
                        elif re.fullmatch(fixed_command_pattern, static_prefix) is None:
                            outcome = NeutralizationOutcome.UNKNOWN
                            reasons.add("fixed_command_prefix_not_supported")
                        elif (
                            re.fullmatch(reviewed_command_pattern, static_prefix)
                            is None
                        ):
                            outcome = NeutralizationOutcome.UNKNOWN
                            reasons.add("fixed_command_template_not_reviewed")
                        elif (
                            re.fullmatch(
                                r"[A-Za-z0-9_./:=,@%+ \t-]*",
                                static_suffix,
                            )
                            is None
                        ):
                            outcome = NeutralizationOutcome.UNKNOWN
                            reasons.add("static_command_suffix_not_supported")
                        else:
                            outcome = NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT
                            reasons.add(
                                "all_tracked_taint_posix_quoted_after_reviewed_command"
                            )
    if not reasons:
        raise NeutralizationAnalysisError(
            "Neutralization analysis produced no outcome or uncertainty."
        )
    return NeutralizationEvaluation(
        neutralization_schema_version=NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
        evaluation_id=neutralization_evaluation_id(
            candidate,
            snapshot.sha256,
            context,
            PYTHON_OS_SYSTEM_NEUTRALIZATION_PROFILE,
            PYTHON_OS_SYSTEM_NEUTRALIZATION_PROFILE_VERSION,
        ),
        profile_id=PYTHON_OS_SYSTEM_NEUTRALIZATION_PROFILE,
        profile_version=PYTHON_OS_SYSTEM_NEUTRALIZATION_PROFILE_VERSION,
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        candidate_id=candidate.candidate_id,
        module_id=module.module_id,
        function_definition_id=candidate.function_definition_id,
        source_sha256=snapshot.sha256,
        context_id=context.context_id,
        context_version=context.context_version,
        context_sha256=analysis_context_sha256(context),
        context_kind=AnalysisContextKind.COMMAND_EXECUTION,
        shell_profile=context.shell_profile,
        sink_target_path=candidate.sink_target_path,
        sink_argument_index=candidate.sink_argument_index,
        sink_span=candidate.sink_span,
        outcome=outcome,
        evidence=evidence,
        reason_codes=tuple(sorted(reasons)),
        limitations=PYTHON_OS_SYSTEM_NEUTRALIZATION_LIMITATIONS,
    )
