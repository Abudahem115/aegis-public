"""Bounded Tree-sitter session for interprocedural Python command-expression semantics."""

import ast

from tree_sitter import Node

from ....parsers import (
    CallExecutionKind,
    CallReference,
    ProjectModule,
    ScopeOwnershipKind,
    SourceSpan,
)
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...data_flow import DefinitionKind, FunctionDataFlow
from ...neutralization import NeutralizationEvidence, NeutralizationMechanism
from ...neutralization.limits import (
    MAX_NEUTRALIZATION_DEFINITION_DEPTH,
    MAX_NEUTRALIZATION_EXPRESSION_NODES,
    MAX_NEUTRALIZATION_FUNCTION_SYNTAX_NODES,
    MAX_NEUTRALIZATION_PROTECTED_SOURCE_SPANS,
)
from ...neutralization.neutralization_evidence_order_key import (
    neutralization_evidence_order_key,
)
from ...neutralization.source_span_order_key import source_span_order_key
from .python_command_expression_analysis import PythonCommandExpressionAnalysis
from .python_command_fragment import PythonCommandFragment
from .python_command_fragment_kind import PythonCommandFragmentKind
from .python_interprocedural_shlex_quote_target_is_trusted import (
    python_interprocedural_shlex_quote_target_is_trusted,
)


class PythonInterproceduralCommandExpressionAnalyzer:
    """Resolve a conservative local expression while one syntax tree is alive.

    Unlike PythonCommandExpressionAnalyzer, raw taint is never recognized from
    a local source call -- the only taint origins this analyzer knows are the
    already-proven terminal-seed parameter binding (see MultiHopFlow
    .terminal_seed_definition_ids) and, for the return-value-bridge seed kind,
    the already-proven terminal-seed call-expression span (see MultiHopFlow
    .terminal_seed_spans) -- since the real source call lives in a different
    function entirely either way.
    """

    def __init__(
        self,
        content: bytes,
        module: ProjectModule,
        function_node: Node,
        data_flow: FunctionDataFlow,
        function_definition_id: str,
        terminal_seed_definition_ids: frozenset[str],
        terminal_seed_spans: frozenset[SourceSpan],
    ) -> None:
        self._content = content
        self._terminal_seed_definition_ids = terminal_seed_definition_ids
        self._terminal_seed_spans = terminal_seed_spans
        self._shlex_target_trusted = (
            python_interprocedural_shlex_quote_target_is_trusted(
                module,
                function_definition_id,
            )
        )
        self._node_count = 0
        self._reasons: set[str] = set()
        self._uses_by_span = {use.span: use for use in data_flow.uses}
        self._definitions_by_id = {
            definition.definition_id: definition for definition in data_flow.definitions
        }
        self._reaching_by_use: dict[str, set[str]] = {}
        for relation in data_flow.reaching_definitions:
            self._reaching_by_use.setdefault(relation.use_id, set()).add(
                relation.definition_id
            )
        self._calls_by_span: dict[SourceSpan, list[CallReference]] = {}
        for call in module.parsed_module.calls:
            if (
                call.execution_kind is CallExecutionKind.RUNTIME
                and call.scope.kind is ScopeOwnershipKind.DEFINITION
                and call.scope.definition_id == function_definition_id
            ):
                self._calls_by_span.setdefault(call.span, []).append(call)
        self._assignment_values: dict[SourceSpan, list[Node]] = {}
        body = function_node.child_by_field_name("body")
        if body is None:
            self._reasons.add("function_body_missing")
            return
        pending = list(reversed(body.named_children))
        indexed_node_count = 0
        while pending:
            node = pending.pop()
            indexed_node_count += 1
            if indexed_node_count > MAX_NEUTRALIZATION_FUNCTION_SYNTAX_NODES:
                self._reasons.add("neutralization_function_syntax_budget_exceeded")
                break
            if node.type in {"function_definition", "class_definition", "lambda"}:
                continue
            if node.type == "assignment":
                target = node.child_by_field_name("left")
                value = node.child_by_field_name("right")
                if (
                    target is not None
                    and value is not None
                    and target.type == "identifier"
                ):
                    self._assignment_values.setdefault(
                        source_span_from_node(target), []
                    ).append(value)
            pending.extend(reversed(node.named_children))

    def analyze(self, expression: Node) -> PythonCommandExpressionAnalysis:
        """Copy fragments or one stable set of fail-closed reason codes."""

        fragments = self._analyze_node(expression, frozenset(), 0)
        if self._reasons:
            fragments = ()
        return PythonCommandExpressionAnalysis(
            fragments=fragments,
            unsupported_reasons=tuple(sorted(self._reasons)),
        )

    def _analyze_node(
        self,
        node: Node,
        active_definition_ids: frozenset[str],
        depth: int,
    ) -> tuple[PythonCommandFragment, ...]:
        self._node_count += 1
        if self._node_count > MAX_NEUTRALIZATION_EXPRESSION_NODES:
            self._reasons.add("neutralization_expression_budget_exceeded")
            return ()
        if depth > MAX_NEUTRALIZATION_DEFINITION_DEPTH:
            self._reasons.add("neutralization_definition_depth_exceeded")
            return ()
        if source_span_from_node(node) in self._terminal_seed_spans:
            return (
                PythonCommandFragment(
                    kind=PythonCommandFragmentKind.RAW_TAINT,
                    static_text=None,
                    source_spans=(source_span_from_node(node),),
                    evidence=(),
                ),
            )
        if node.type in {"string", "concatenated_string"}:
            return self._analyze_static_string(node)
        if node.type == "identifier":
            return self._analyze_identifier(node, active_definition_ids, depth)
        if node.type == "call":
            return self._analyze_call(node, active_definition_ids, depth)
        if node.type == "binary_operator":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is None or right is None:
                self._reasons.add("binary_operator_fields_missing")
                return ()
            operator = self._content[left.end_byte : right.start_byte].strip()
            if operator != b"+":
                self._reasons.add("command_expression_operator_not_supported")
                return ()
            return (
                *self._analyze_node(left, active_definition_ids, depth),
                *self._analyze_node(right, active_definition_ids, depth),
            )
        if node.type == "parenthesized_expression" and len(node.named_children) == 1:
            return self._analyze_node(
                node.named_children[0], active_definition_ids, depth
            )
        self._reasons.add("command_expression_syntax_not_supported")
        return ()

    def _analyze_static_string(
        self,
        node: Node,
    ) -> tuple[PythonCommandFragment, ...]:
        source_text = self._content[node.start_byte : node.end_byte].decode("utf-8")
        try:
            value = ast.literal_eval(source_text)
        except (MemoryError, RecursionError, SyntaxError, ValueError):
            self._reasons.add("command_string_literal_not_supported")
            return ()
        if not isinstance(value, str):
            self._reasons.add("command_literal_is_not_text")
            return ()
        return (
            PythonCommandFragment(
                kind=PythonCommandFragmentKind.STATIC_TEXT,
                static_text=value,
                source_spans=(),
                evidence=(),
            ),
        )

    def _analyze_identifier(
        self,
        node: Node,
        active_definition_ids: frozenset[str],
        depth: int,
    ) -> tuple[PythonCommandFragment, ...]:
        use = self._uses_by_span.get(source_span_from_node(node))
        if use is None:
            self._reasons.add("command_identifier_has_no_local_use_fact")
            return ()
        reaching_ids = tuple(sorted(self._reaching_by_use.get(use.use_id, ())))
        if len(reaching_ids) != 1:
            self._reasons.add("command_identifier_reaching_definition_not_unique")
            return ()
        definition_id = reaching_ids[0]
        if definition_id in self._terminal_seed_definition_ids:
            return (
                PythonCommandFragment(
                    kind=PythonCommandFragmentKind.RAW_TAINT,
                    static_text=None,
                    source_spans=(source_span_from_node(node),),
                    evidence=(),
                ),
            )
        if definition_id in active_definition_ids:
            self._reasons.add("command_definition_cycle_not_supported")
            return ()
        definition = self._definitions_by_id.get(definition_id)
        if definition is None:
            self._reasons.add("command_definition_missing")
            return ()
        if definition.kind is not DefinitionKind.ASSIGNMENT:
            self._reasons.add("command_definition_kind_not_supported")
            return ()
        values = tuple(self._assignment_values.get(definition.span, ()))
        if len(values) != 1:
            self._reasons.add("command_assignment_value_not_unique")
            return ()
        return self._analyze_node(
            values[0],
            active_definition_ids | {definition_id},
            depth + 1,
        )

    def _analyze_call(
        self,
        node: Node,
        active_definition_ids: frozenset[str],
        depth: int,
    ) -> tuple[PythonCommandFragment, ...]:
        span = source_span_from_node(node)
        calls = tuple(call for call in self._calls_by_span.get(span, ()))
        if len(calls) != 1 or calls[0].target_path is None:
            self._reasons.add("command_call_target_not_unique")
            return ()
        target_path = calls[0].target_path
        if target_path != ("shlex", "quote"):
            self._reasons.add("command_value_transform_not_supported")
            return ()
        if not self._shlex_target_trusted:
            self._reasons.add("shlex_quote_static_identity_not_established")
            return ()
        arguments = node.child_by_field_name("arguments")
        if (
            arguments is None
            or len(arguments.named_children) != 1
            or arguments.named_children[0].type == "keyword_argument"
        ):
            self._reasons.add("shlex_quote_arguments_not_supported")
            return ()
        protected = self._analyze_node(
            arguments.named_children[0], active_definition_ids, depth
        )
        if self._reasons:
            return ()
        if not protected or any(
            fragment.kind is PythonCommandFragmentKind.SHLEX_QUOTED_TAINT
            for fragment in protected
        ):
            self._reasons.add("nested_or_empty_shlex_quote_not_supported")
            return ()
        source_spans = tuple(
            sorted(
                {
                    source_span
                    for fragment in protected
                    for source_span in fragment.source_spans
                },
                key=source_span_order_key,
            )
        )
        if not source_spans:
            self._reasons.add("shlex_quote_has_no_tracked_source")
            return ()
        if len(source_spans) > MAX_NEUTRALIZATION_PROTECTED_SOURCE_SPANS:
            self._reasons.add("neutralization_protected_source_budget_exceeded")
            return ()
        evidence = NeutralizationEvidence(
            mechanism=NeutralizationMechanism.PYTHON_SHLEX_QUOTE,
            target_path=("shlex", "quote"),
            span=span,
            protected_source_spans=source_spans,
        )
        return (
            PythonCommandFragment(
                kind=PythonCommandFragmentKind.SHLEX_QUOTED_TAINT,
                static_text=None,
                source_spans=source_spans,
                evidence=tuple(
                    sorted((evidence,), key=neutralization_evidence_order_key)
                ),
            ),
        )
