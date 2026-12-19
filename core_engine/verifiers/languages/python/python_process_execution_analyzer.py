"""Bounded live-tree analyzer for Python subprocess execution contexts."""

import ast
from dataclasses import replace
from pathlib import PurePosixPath, PureWindowsPath

from tree_sitter import Node

from ....exceptions import TaintAnalysisError, VerifierResourceLimitError
from ....parsers import CallReference, ProjectModule, SourceSpan
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...data_flow import DefinitionKind, FunctionDataFlow
from ...process_execution import (
    ProcessArgumentsShape,
    ProcessControlKind,
    ProcessExecutableResolution,
    ProcessExecutableSource,
    ProcessExecutionCompleteness,
    ProcessExecutionContext,
    ProcessInvocationAPI,
    ProcessInvocationEvaluation,
    ProcessPlatformProfile,
    ProcessShellMode,
    ProcessTaintEvidence,
    process_invocation_evaluation_id,
)
from ...process_execution.constants import PROCESS_INVOCATION_SCHEMA_VERSION
from ...process_execution.limits import (
    MAX_PROCESS_SYNTAX_NODES_PER_FUNCTION,
    MAX_TEXT_EXPRESSION_DEPTH,
    MAX_TEXT_EXPRESSION_STEPS,
    MAX_TEXT_NAME_RESOLUTION_DEPTH,
)
from ...process_execution.process_control_kind_order_key import (
    process_control_kind_order_key,
)
from ...process_execution.process_taint_evidence_order_key import (
    process_taint_evidence_order_key,
)
from ...taint import FunctionTaint, TaintFlow
from .python_process_text_call_is_trusted import python_process_text_call_is_trusted
from .python_subprocess_target_is_trusted import (
    python_subprocess_target_is_trusted,
)


class PythonProcessExecutionAnalyzer:
    """Classify selected calls while every native syntax node remains local."""

    def __init__(
        self,
        content: bytes,
        module: ProjectModule,
        function_node: Node,
        data_flow: FunctionDataFlow,
        function_taint: FunctionTaint,
        context: ProcessExecutionContext,
    ) -> None:
        self._content = content
        self._module = module
        self._definition_id = data_flow.definition_id
        self._context = context
        self._uses = data_flow.uses
        self._text_expression_steps = 0
        self._text_budget_exhausted = False
        self._text_identity_cache: dict[SourceSpan, bool] = {}
        self._reaching_by_use: dict[str, set[str]] = {}
        for relation in data_flow.reaching_definitions:
            self._reaching_by_use.setdefault(relation.use_id, set()).add(
                relation.definition_id
            )
        self._flows_by_sink: dict[SourceSpan, list[TaintFlow]] = {}
        for flow in function_taint.flows:
            self._flows_by_sink.setdefault(flow.sink_span, []).append(flow)
        self._parser_calls_by_span: dict[SourceSpan, list[CallReference]] = {}
        for call in module.parsed_module.calls:
            self._parser_calls_by_span.setdefault(call.span, []).append(call)
        self._definitions_by_id = {
            value.definition_id: value for value in data_flow.definitions
        }
        self._assignment_values: list[tuple[SourceSpan, Node]] = []
        self._syntax_calls_by_span: dict[SourceSpan, list[Node]] = {}
        body = function_node.child_by_field_name("body")
        if body is None:
            raise TaintAnalysisError(
                "Pinned Python grammar omitted a function body during process analysis."
            )
        pending = list(reversed(body.named_children))
        inspected = 0
        while pending:
            node = pending.pop()
            inspected += 1
            if inspected > MAX_PROCESS_SYNTAX_NODES_PER_FUNCTION:
                raise VerifierResourceLimitError(
                    "Python process-execution syntax budget exceeded.",
                    f"Definition: {data_flow.definition_id}.",
                )
            if node.type in {"function_definition", "class_definition", "lambda"}:
                continue
            if node.type == "call":
                self._syntax_calls_by_span.setdefault(
                    source_span_from_node(node), []
                ).append(node)
            if node.type == "assignment":
                target = node.child_by_field_name("left")
                value = node.child_by_field_name("right")
                if target is not None and value is not None:
                    self._assignment_values.append(
                        (source_span_from_node(target), value)
                    )
            pending.extend(reversed(node.named_children))

    def analyze_call(self, call: CallReference) -> ProcessInvocationEvaluation:
        """Return one native-free deterministic classification."""

        self._text_expression_steps = 0
        self._text_budget_exhausted = False

        nodes = tuple(self._syntax_calls_by_span.get(call.span, ()))
        if len(nodes) != 1:
            raise TaintAnalysisError(
                "Parser subprocess call has no unique live Python syntax node.",
                f"Call starts at byte {call.span.start_byte}.",
            )
        call_node = nodes[0]
        arguments = call_node.child_by_field_name("arguments")
        if arguments is None:
            raise TaintAnalysisError(
                "Pinned Python grammar omitted subprocess arguments.",
                f"Call starts at byte {call.span.start_byte}.",
            )
        api_by_target: dict[tuple[str, ...], ProcessInvocationAPI] = {
            ("subprocess", "run"): ProcessInvocationAPI.RUN,
            ("subprocess", "Popen"): ProcessInvocationAPI.POPEN,
            ("subprocess", "call"): ProcessInvocationAPI.CALL,
            ("subprocess", "check_call"): ProcessInvocationAPI.CHECK_CALL,
            ("subprocess", "check_output"): ProcessInvocationAPI.CHECK_OUTPUT,
        }
        if call.target_path not in api_by_target:
            raise TaintAnalysisError(
                "Python process analyzer received an unsupported target path."
            )
        call_flows = tuple(self._flows_by_sink.get(call.span, ()))
        reasons: set[str] = set()
        roles_by_flow: dict[str, tuple[ProcessControlKind, int | None]] = {}
        if not python_subprocess_target_is_trusted(
            self._module,
            self._definition_id,
        ):
            reasons.add("subprocess_static_identity_not_established")
            for flow in call_flows:
                roles_by_flow[flow.flow_id] = (ProcessControlKind.UNKNOWN, None)
            return self._evaluation(
                call,
                api_by_target[call.target_path],
                ProcessShellMode.UNKNOWN,
                ProcessArgumentsShape.UNKNOWN,
                ProcessExecutableSource.UNKNOWN,
                ProcessExecutableResolution.UNKNOWN,
                call_flows,
                roles_by_flow,
                reasons,
            )
        named_arguments = tuple(arguments.named_children)
        positional: list[tuple[int, Node]] = []
        keywords: dict[str, list[tuple[int, Node]]] = {}
        dynamic_arguments = False
        for argument_index, argument in enumerate(named_arguments):
            if argument.type == "keyword_argument":
                name = argument.child_by_field_name("name")
                value = argument.child_by_field_name("value")
                if name is None or value is None:
                    raise TaintAnalysisError(
                        "Pinned Python grammar omitted keyword argument fields."
                    )
                name_text = self._content[name.start_byte : name.end_byte].decode(
                    "utf-8"
                )
                keywords.setdefault(name_text, []).append((argument_index, value))
            elif argument.type in {"dictionary_splat", "list_splat"}:
                dynamic_arguments = True
            else:
                positional.append((argument_index, argument))
        if dynamic_arguments:
            reasons.add("dynamic_call_arguments_not_supported")
        if len(positional) > 1:
            reasons.add("positional_process_options_not_supported")
        args_candidates = positional[:1] + keywords.get("args", [])
        args_index: int | None = None
        args_node: Node | None = None
        if len(args_candidates) == 1:
            args_index, args_node = args_candidates[0]
        else:
            reasons.add("process_args_not_unique")
        shell_values = keywords.get("shell", [])
        if len(shell_values) > 1:
            reasons.add("shell_keyword_not_unique")
        shell_mode = ProcessShellMode.UNKNOWN
        if not dynamic_arguments and len(shell_values) == 1:
            shell_value = shell_values[0][1]
            if shell_value.type == "true":
                shell_mode = ProcessShellMode.ENABLED
            elif shell_value.type == "false":
                shell_mode = ProcessShellMode.DISABLED
            else:
                reasons.add("shell_mode_not_static")
        elif not dynamic_arguments and not shell_values and len(positional) <= 1:
            shell_mode = ProcessShellMode.DISABLED
        else:
            reasons.add("shell_mode_not_static")
        executable_values = keywords.get("executable", [])
        executable_index: int | None = None
        executable_node: Node | None = None
        if len(executable_values) == 1 and not dynamic_arguments:
            executable_index, executable_node = executable_values[0]
        elif len(executable_values) > 1:
            reasons.add("executable_keyword_not_unique")
        elif dynamic_arguments:
            reasons.add("executable_override_not_resolved")
        args_shape = self._arguments_shape(args_node, call_flows)
        if self._text_budget_exhausted:
            reasons.add("process_text_proof_budget_exceeded")
        if args_shape is ProcessArgumentsShape.UNKNOWN:
            reasons.add("process_args_shape_not_supported")
        executable_source, executable_resolution, executable_literal = (
            self._executable_semantics(
                shell_mode,
                args_shape,
                args_node,
                args_index,
                executable_node,
                executable_index,
                call_flows,
            )
        )
        if executable_resolution is ProcessExecutableResolution.PATH_SEARCH_LITERAL:
            reasons.add("executable_uses_path_search")
        if executable_resolution is ProcessExecutableResolution.RELATIVE_LITERAL:
            reasons.add("executable_uses_relative_path")
        if executable_resolution is ProcessExecutableResolution.UNKNOWN:
            reasons.add("executable_resolution_not_static")
        flows_by_argument_index: dict[int, list[TaintFlow]] = {}
        for flow in call_flows:
            flows_by_argument_index.setdefault(flow.sink_argument_index, []).append(
                flow
            )
        args_flows = tuple(
            flows_by_argument_index.get(-1 if args_index is None else args_index, ())
        )
        executable_flows = tuple(
            flows_by_argument_index.get(
                -1 if executable_index is None else executable_index,
                (),
            )
        )
        if executable_flows:
            for flow in executable_flows:
                roles_by_flow[flow.flow_id] = (
                    (
                        ProcessControlKind.UNKNOWN
                        if shell_mode is ProcessShellMode.ENABLED
                        and self._context.platform_profile
                        is ProcessPlatformProfile.WINDOWS
                        else ProcessControlKind.EXECUTABLE_SELECTION
                    ),
                    None,
                )
            if (
                shell_mode is ProcessShellMode.ENABLED
                and self._context.platform_profile is ProcessPlatformProfile.WINDOWS
            ):
                reasons.add("windows_shell_executable_override_not_modeled")
            else:
                reasons.add("executable_selection_control")
        if args_node is not None:
            if args_shape is ProcessArgumentsShape.SEQUENCE:
                self._classify_sequence_flows(
                    args_node,
                    args_flows,
                    shell_mode,
                    executable_node is not None,
                    executable_literal,
                    roles_by_flow,
                    reasons,
                )
            elif args_shape is ProcessArgumentsShape.TEXT:
                for flow in args_flows:
                    if shell_mode is ProcessShellMode.ENABLED:
                        role = ProcessControlKind.SHELL_COMMAND
                        reasons.add("shell_command_control")
                    elif (
                        shell_mode is ProcessShellMode.DISABLED
                        and self._context.platform_profile
                        is ProcessPlatformProfile.POSIX
                    ):
                        role = (
                            ProcessControlKind.ARGUMENT
                            if executable_node is not None
                            else ProcessControlKind.EXECUTABLE_SELECTION
                        )
                        reasons.add(
                            "shell_separated_argument"
                            if role is ProcessControlKind.ARGUMENT
                            else "executable_selection_control"
                        )
                    else:
                        role = ProcessControlKind.UNKNOWN
                        reasons.add("text_args_platform_semantics_not_modeled")
                    roles_by_flow[flow.flow_id] = (role, None)
            else:
                for flow in args_flows:
                    roles_by_flow[flow.flow_id] = (
                        ProcessControlKind.UNKNOWN,
                        None,
                    )
                if args_flows:
                    reasons.add("process_operand_role_unknown")
        for flow in call_flows:
            if flow.flow_id not in roles_by_flow:
                roles_by_flow[flow.flow_id] = (ProcessControlKind.UNKNOWN, None)
                reasons.add("non_command_keyword_taint_not_modeled")
        if any(
            role is ProcessControlKind.ARGUMENT for role, _ in roles_by_flow.values()
        ):
            reasons.add("target_program_semantics_not_modeled")
        if any(
            role is ProcessControlKind.UNKNOWN for role, _ in roles_by_flow.values()
        ):
            reasons.add("process_operand_role_unknown")
        return self._evaluation(
            call,
            api_by_target[call.target_path],
            shell_mode,
            args_shape,
            executable_source,
            executable_resolution,
            call_flows,
            roles_by_flow,
            reasons,
        )

    def _arguments_shape(
        self,
        args_node: Node | None,
        call_flows: tuple[TaintFlow, ...],
    ) -> ProcessArgumentsShape:
        if args_node is None:
            return ProcessArgumentsShape.UNKNOWN
        node = self._unwrap_parentheses(args_node)
        if node.type in {"list", "tuple"}:
            return ProcessArgumentsShape.SEQUENCE
        if self._expression_is_text(node, call_flows):
            return ProcessArgumentsShape.TEXT
        return ProcessArgumentsShape.UNKNOWN

    def _expression_is_text(
        self,
        node: Node,
        call_flows: tuple[TaintFlow, ...],
        visited: frozenset[str] = frozenset(),
        depth: int = 0,
    ) -> bool:
        self._text_expression_steps += 1
        if (
            self._text_expression_steps > MAX_TEXT_EXPRESSION_STEPS
            or depth > MAX_TEXT_EXPRESSION_DEPTH
        ):
            self._text_budget_exhausted = True
            return False
        node = self._unwrap_parentheses(node)
        if self._literal_text(node) is not None:
            return True
        span = source_span_from_node(node)
        if (
            node.type == "call"
            and any(
                flow.source_span == span and flow.source_target_path == ("input",)
                for flow in call_flows
            )
            and self._text_call_identity_is_trusted(node)
        ):
            return True
        if node.type == "call" and self._call_returns_text(node):
            return True
        if node.type in {"identifier", "keyword_identifier"}:
            return self._name_is_text(node, call_flows, visited)
        if node.type != "binary_operator":
            return False
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return False
        operator = self._content[left.end_byte : right.start_byte].strip()
        return (
            operator == b"+"
            and self._expression_is_text(left, call_flows, visited, depth + 1)
            and self._expression_is_text(right, call_flows, visited, depth + 1)
        )

    def _call_returns_text(self, node: Node) -> bool:
        """Accept only calls whose return type is `str` by definition.

        Two entries, both unambiguous: `shlex.quote`, which this engine already
        models as the shell neutraliser, and `str`. Neither can return a
        sequence, so reading the argument shape as text cannot misdescribe what
        the process actually runs.

        The set is closed on purpose. Guessing a return type wrongly here would
        make the classification complete on a misreading, and completeness is
        what a confident clear rests on.
        """

        function = node.child_by_field_name("function")
        if function is None:
            return False
        text = self._content[function.start_byte : function.end_byte].decode(
            "utf-8", errors="replace"
        )
        return text in {"shlex.quote", "str"} and self._text_call_identity_is_trusted(
            node
        )

    def _text_call_identity_is_trusted(self, node: Node) -> bool:
        span = source_span_from_node(node)
        cached = self._text_identity_cache.get(span)
        if cached is not None:
            return cached
        calls = self._parser_calls_by_span.get(span, ())
        result = len(calls) == 1 and python_process_text_call_is_trusted(
            self._module, calls[0], node
        )
        self._text_identity_cache[span] = result
        return result

    def _name_is_text(
        self,
        node: Node,
        call_flows: tuple[TaintFlow, ...],
        visited: frozenset[str],
    ) -> bool:
        """Follow a name to its definitions and require every one to be text.

        `subprocess.run(command, shell=True)` says nothing about whether
        `command` holds a string or a sequence, and the two mean different
        things to the shell. A name is only reported as text when **every**
        definition that may reach it assigns a text expression -- one unknown
        definition, one sequence literal, or a name whose definitions cannot
        be found is enough to leave the shape UNKNOWN.

        That direction matters. The shape feeds process-execution
        completeness, and completeness is what a confident clear rests on, so
        an optimistic answer here could clear a program on a misread of what
        it actually runs.
        """

        span = source_span_from_node(node)
        uses = tuple(value for value in self._uses if value.span == span)
        if len(uses) != 1:
            return False
        definition_ids = self._reaching_by_use.get(uses[0].use_id, set())
        if not definition_ids or len(visited) > MAX_TEXT_NAME_RESOLUTION_DEPTH:
            return False
        for definition_id in sorted(definition_ids):
            if definition_id in visited:
                return False
            definition = self._definitions_by_id.get(definition_id)
            if definition is None or definition.kind is not DefinitionKind.ASSIGNMENT:
                return False
            values = tuple(
                value
                for target_span, value in self._assignment_values
                if definition.span == target_span
            )
            if len(values) != 1:
                return False
            if not self._expression_is_text(
                values[0], call_flows, visited | {definition_id}
            ):
                return False
        return True

    def _executable_semantics(
        self,
        shell_mode: ProcessShellMode,
        args_shape: ProcessArgumentsShape,
        args_node: Node | None,
        args_index: int | None,
        executable_node: Node | None,
        executable_index: int | None,
        call_flows: tuple[TaintFlow, ...],
    ) -> tuple[ProcessExecutableSource, ProcessExecutableResolution, str | None]:
        if shell_mode is ProcessShellMode.UNKNOWN:
            return (
                ProcessExecutableSource.UNKNOWN,
                ProcessExecutableResolution.UNKNOWN,
                None,
            )
        if executable_node is not None and executable_index is not None:
            if (
                shell_mode is ProcessShellMode.ENABLED
                and self._context.platform_profile is ProcessPlatformProfile.WINDOWS
            ):
                return (
                    ProcessExecutableSource.EXECUTABLE_KEYWORD,
                    ProcessExecutableResolution.UNKNOWN,
                    None,
                )
            executable_flows = tuple(
                flow
                for flow in call_flows
                if flow.sink_argument_index == executable_index
            )
            if executable_flows:
                return (
                    ProcessExecutableSource.EXECUTABLE_KEYWORD,
                    ProcessExecutableResolution.TAINTED,
                    None,
                )
            literal = self._literal_text(executable_node)
            return (
                ProcessExecutableSource.EXECUTABLE_KEYWORD,
                self._resolution_for_literal(literal),
                literal,
            )
        if shell_mode is ProcessShellMode.ENABLED:
            return (
                ProcessExecutableSource.IMPLICIT_SHELL,
                ProcessExecutableResolution.IMPLICIT_SHELL,
                None,
            )
        if args_node is None or args_index is None:
            return (
                ProcessExecutableSource.UNKNOWN,
                ProcessExecutableResolution.UNKNOWN,
                None,
            )
        if args_shape is ProcessArgumentsShape.SEQUENCE:
            elements = tuple(self._unwrap_parentheses(args_node).named_children)
            if not elements or any(
                value.type in {"list_splat", "dictionary_splat"} for value in elements
            ):
                return (
                    ProcessExecutableSource.ARGS_FIRST_ELEMENT,
                    ProcessExecutableResolution.UNKNOWN,
                    None,
                )
            first_flows = tuple(
                flow
                for flow in call_flows
                if flow.sink_argument_index == args_index
                and self._flow_matches_node(flow, elements[0])
            )
            if first_flows:
                return (
                    ProcessExecutableSource.ARGS_FIRST_ELEMENT,
                    ProcessExecutableResolution.TAINTED,
                    None,
                )
            literal = self._literal_text(elements[0])
            return (
                ProcessExecutableSource.ARGS_FIRST_ELEMENT,
                self._resolution_for_literal(literal),
                literal,
            )
        if args_shape is ProcessArgumentsShape.TEXT:
            args_flows = tuple(
                flow for flow in call_flows if flow.sink_argument_index == args_index
            )
            if args_flows:
                return (
                    ProcessExecutableSource.ARGS_FIRST_ELEMENT,
                    ProcessExecutableResolution.TAINTED,
                    None,
                )
            literal = self._literal_text(args_node)
            return (
                ProcessExecutableSource.ARGS_FIRST_ELEMENT,
                self._resolution_for_literal(literal),
                literal,
            )
        return (
            ProcessExecutableSource.UNKNOWN,
            ProcessExecutableResolution.UNKNOWN,
            None,
        )

    def _classify_sequence_flows(
        self,
        args_node: Node,
        args_flows: tuple[TaintFlow, ...],
        shell_mode: ProcessShellMode,
        has_executable_override: bool,
        executable_literal: str | None,
        roles_by_flow: dict[str, tuple[ProcessControlKind, int | None]],
        reasons: set[str],
    ) -> None:
        elements = tuple(self._unwrap_parentheses(args_node).named_children)
        if any(value.type in {"list_splat", "dictionary_splat"} for value in elements):
            for flow in args_flows:
                roles_by_flow[flow.flow_id] = (ProcessControlKind.UNKNOWN, None)
            reasons.add("sequence_expansion_not_supported")
            return
        if shell_mode is ProcessShellMode.ENABLED:
            for flow in args_flows:
                roles_by_flow[flow.flow_id] = (ProcessControlKind.UNKNOWN, None)
            if args_flows:
                reasons.add("shell_true_sequence_semantics_not_supported")
            return
        indices_by_flow: dict[str, list[int]] = {
            flow.flow_id: [] for flow in args_flows
        }
        for argv_index, element in enumerate(elements):
            for flow in args_flows:
                if self._flow_matches_node(flow, element):
                    indices_by_flow[flow.flow_id].append(argv_index)
        command_index = self._explicit_shell_command_index(
            executable_literal,
            elements,
        )
        batch_dispatch = self._is_windows_batch(executable_literal)
        for flow in args_flows:
            indices = tuple(indices_by_flow[flow.flow_id])
            if len(indices) != 1 or shell_mode is ProcessShellMode.UNKNOWN:
                roles_by_flow[flow.flow_id] = (ProcessControlKind.UNKNOWN, None)
                reasons.add("sequence_taint_position_not_unique")
                continue
            argv_index = indices[0]
            if command_index is not None and argv_index == command_index:
                role = ProcessControlKind.SHELL_COMMAND
                reasons.add("explicit_shell_command_control")
            elif argv_index == 0 and not has_executable_override:
                role = ProcessControlKind.EXECUTABLE_SELECTION
                reasons.add("executable_selection_control")
            elif batch_dispatch:
                role = ProcessControlKind.UNKNOWN
                reasons.add("windows_batch_shell_dispatch_not_modeled")
            else:
                role = ProcessControlKind.ARGUMENT
                reasons.add("shell_separated_argument")
            roles_by_flow[flow.flow_id] = (role, argv_index)

    def _flow_matches_node(self, flow: TaintFlow, node: Node) -> bool:
        span = source_span_from_node(node)
        if (
            flow.source_span.start_byte >= span.start_byte
            and flow.source_span.end_byte <= span.end_byte
        ):
            return True
        for use in self._uses:
            if (
                use.span.start_byte < span.start_byte
                or use.span.end_byte > span.end_byte
            ):
                continue
            if any(
                definition_id in flow.definition_chain
                for definition_id in self._reaching_by_use.get(use.use_id, ())
            ):
                return True
        return False

    def _explicit_shell_command_index(
        self,
        executable_literal: str | None,
        elements: tuple[Node, ...],
    ) -> int | None:
        if executable_literal is None or len(elements) < 3:
            return None
        executable_name = executable_literal.replace("\\", "/").rsplit("/", 1)[-1]
        executable_name = executable_name.casefold()
        flag = self._literal_text(elements[1])
        if flag is None:
            return None
        normalized_flag = flag.casefold()
        if self._context.platform_profile is ProcessPlatformProfile.POSIX:
            if executable_name in {"sh", "bash", "dash", "ksh", "zsh"} and flag == "-c":
                return 2
            return None
        if executable_name in {"cmd", "cmd.exe"} and normalized_flag in {"/c", "/k"}:
            return 2
        if executable_name in {
            "powershell",
            "powershell.exe",
            "pwsh",
            "pwsh.exe",
        } and normalized_flag in {
            "-c",
            "-command",
        }:
            return 2
        return None

    def _is_windows_batch(self, executable_literal: str | None) -> bool:
        return (
            self._context.platform_profile is ProcessPlatformProfile.WINDOWS
            and executable_literal is not None
            and executable_literal.casefold().endswith((".bat", ".cmd"))
        )

    def _resolution_for_literal(
        self,
        literal: str | None,
    ) -> ProcessExecutableResolution:
        if literal is None or not literal:
            return ProcessExecutableResolution.UNKNOWN
        if self._context.platform_profile is ProcessPlatformProfile.POSIX:
            absolute = PurePosixPath(literal).is_absolute()
            relative_path = "/" in literal
        else:
            absolute = PureWindowsPath(literal).is_absolute()
            relative_path = (
                "/" in literal
                or "\\" in literal
                or bool(PureWindowsPath(literal).drive)
            )
        if absolute:
            return ProcessExecutableResolution.ABSOLUTE_LITERAL
        if relative_path:
            return ProcessExecutableResolution.RELATIVE_LITERAL
        return ProcessExecutableResolution.PATH_SEARCH_LITERAL

    def _literal_text(self, node: Node) -> str | None:
        node = self._unwrap_parentheses(node)
        if node.type not in {"string", "concatenated_string"}:
            return None
        source_text = self._content[node.start_byte : node.end_byte].decode("utf-8")
        try:
            value = ast.literal_eval(source_text)
        except (MemoryError, RecursionError, SyntaxError, ValueError):
            return None
        return value if isinstance(value, str) else None

    def _unwrap_parentheses(self, node: Node) -> Node:
        current = node
        while (
            current.type == "parenthesized_expression"
            and len(current.named_children) == 1
        ):
            current = current.named_children[0]
        return current

    def _evaluation(
        self,
        call: CallReference,
        api: ProcessInvocationAPI,
        shell_mode: ProcessShellMode,
        args_shape: ProcessArgumentsShape,
        executable_source: ProcessExecutableSource,
        executable_resolution: ProcessExecutableResolution,
        call_flows: tuple[TaintFlow, ...],
        roles_by_flow: dict[str, tuple[ProcessControlKind, int | None]],
        reasons: set[str],
    ) -> ProcessInvocationEvaluation:
        evidence = tuple(
            sorted(
                (
                    ProcessTaintEvidence(
                        taint_flow_id=flow.flow_id,
                        source_target_path=flow.source_target_path,
                        source_span=flow.source_span,
                        sink_argument_index=flow.sink_argument_index,
                        argv_index=roles_by_flow[flow.flow_id][1],
                        control_kind=roles_by_flow[flow.flow_id][0],
                        definition_chain=flow.definition_chain,
                    )
                    for flow in call_flows
                ),
                key=process_taint_evidence_order_key,
            )
        )
        if not evidence:
            reasons.add("no_tracked_input_control")
        control_kinds = tuple(
            sorted(
                {value.control_kind for value in evidence},
                key=process_control_kind_order_key,
            )
        )
        is_partial = (
            ProcessControlKind.UNKNOWN in control_kinds
            or shell_mode is ProcessShellMode.UNKNOWN
            or args_shape is ProcessArgumentsShape.UNKNOWN
            or executable_source is ProcessExecutableSource.UNKNOWN
            or executable_resolution is ProcessExecutableResolution.UNKNOWN
        )
        evaluation = ProcessInvocationEvaluation(
            invocation_schema_version=PROCESS_INVOCATION_SCHEMA_VERSION,
            evaluation_id="",
            function_definition_id=self._definition_id,
            target_path=call.target_path or (),
            span=call.span,
            api=api,
            shell_mode=shell_mode,
            arguments_shape=args_shape,
            executable_source=executable_source,
            executable_resolution=executable_resolution,
            completeness=(
                ProcessExecutionCompleteness.PARTIAL
                if is_partial
                else ProcessExecutionCompleteness.COMPLETE
            ),
            control_kinds=control_kinds,
            evidence=evidence,
            reason_codes=tuple(sorted(reasons)),
        )
        return replace(
            evaluation,
            evaluation_id=process_invocation_evaluation_id(evaluation),
        )
