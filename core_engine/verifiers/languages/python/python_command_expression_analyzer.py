"""Bounded Tree-sitter session for Python command-expression semantics."""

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
from ...rules import RuleCandidate, TaintRuleDefinition
from .python_command_expression_analysis import PythonCommandExpressionAnalysis
from .python_command_fragment import PythonCommandFragment
from .python_command_fragment_kind import PythonCommandFragmentKind
from .python_format_string_parts import python_format_string_parts
from .python_function_constant_names import python_function_constant_names
from .python_shlex_quote_target_is_trusted import (
    python_shlex_quote_target_is_trusted,
)
from .python_span_excluded_by_constant import python_span_excluded_by_constant


def _is_empty_container_literal(node: Node) -> bool:
    return node.type in {"list", "dictionary", "tuple", "set"} and not (
        node.named_children
    )


class PythonCommandExpressionAnalyzer:
    """Resolve a conservative local expression while one syntax tree is alive."""

    def __init__(
        self,
        content: bytes,
        module: ProjectModule,
        function_node: Node,
        data_flow: FunctionDataFlow,
        rule: TaintRuleDefinition,
        candidate: RuleCandidate,
    ) -> None:
        self._content = content
        self._source_targets = frozenset(rule.taint_policy.source_call_targets)
        self._shlex_target_trusted = python_shlex_quote_target_is_trusted(
            module,
            candidate,
        )
        self._node_count = 0
        self._reasons: set[str] = set()
        self._function_node = function_node
        self._constant_names = python_function_constant_names(function_node)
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
                and call.scope.definition_id == candidate.function_definition_id
            ):
                self._calls_by_span.setdefault(call.span, []).append(call)
        self._assignment_values: dict[SourceSpan, list[Node]] = {}
        self._augmented_values: dict[SourceSpan, list[Node]] = {}
        self._iteration_values: dict[SourceSpan, list[Node]] = {}
        # base-identifier span -> (key node or None, stored value node).
        # Keyed the same way the data flow keys a CONTAINER_MUTATION, so a
        # definition found there resolves to the values written at it.
        self._container_values: dict[
            SourceSpan, list[tuple[Node | None, Node]]
        ] = {}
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
            if node.type in {"for_statement", "for_in_clause"}:
                target = node.child_by_field_name("left")
                iterable = node.child_by_field_name("right")
                if (
                    target is not None
                    and iterable is not None
                    and target.type == "identifier"
                ):
                    self._iteration_values.setdefault(
                        source_span_from_node(target), []
                    ).append(iterable)
            if node.type == "call":
                self._index_container_call(node)
            if node.type in {"assignment", "augmented_assignment"}:
                target = node.child_by_field_name("left")
                value = node.child_by_field_name("right")
                if (
                    node.type == "assignment"
                    and target is not None
                    and value is not None
                    and target.type == "subscript"
                ):
                    base = target.child_by_field_name("value")
                    if base is not None and base.type == "identifier":
                        self._container_values.setdefault(
                            source_span_from_node(base), []
                        ).append((target.child_by_field_name("subscript"), value))
                if (
                    target is not None
                    and value is not None
                    and target.type == "identifier"
                ):
                    if node.type == "assignment":
                        self._assignment_values.setdefault(
                            source_span_from_node(target), []
                        ).append(value)
                    # `s += x` concatenates. `s *= n`, `s |= x` and the rest do
                    # something else entirely and are indexed nowhere, so the
                    # name resolves to no value and the expression is refused.
                    elif (
                        self._content[target.end_byte : value.start_byte].strip()
                        == b"+="
                    ):
                        self._augmented_values.setdefault(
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
        if node.type in {"string", "concatenated_string"}:
            parts = python_format_string_parts(self._content, node)
            if parts is not None:
                return self._analyze_format_string(
                    parts, active_definition_ids, depth
                )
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
        if node.type == "subscript":
            return self._analyze_subscript(node, active_definition_ids, depth)
        if node.type == "parenthesized_expression" and len(node.named_children) == 1:
            return self._analyze_node(
                node.named_children[0], active_definition_ids, depth
            )
        self._reasons.add("command_expression_syntax_not_supported")
        return ()

    def _analyze_format_string(
        self,
        parts: tuple[Node, ...],
        active_definition_ids: frozenset[str],
        depth: int,
    ) -> tuple[PythonCommandFragment, ...]:
        """Read an f-string as the concatenation `+` already means here.

        `f"echo {param}"` and `"echo " + param` describe the same command, and
        the second was already understood. The literal parts arrive with
        nothing to decode -- `python_format_string_parts` refuses any f-string
        whose text needs escape or brace-doubling rules applied -- so the bytes
        between the delimiters are the text.
        """

        fragments: list[PythonCommandFragment] = []
        for part in parts:
            if part.type == "interpolation":
                fragments.extend(
                    self._analyze_node(
                        part.named_children[0], active_definition_ids, depth
                    )
                )
                continue
            try:
                text = self._content[part.start_byte : part.end_byte].decode("utf-8")
            except UnicodeDecodeError:
                self._reasons.add("command_format_string_text_not_utf8")
                return ()
            fragments.append(
                PythonCommandFragment(
                    kind=PythonCommandFragmentKind.STATIC_TEXT,
                    static_text=text,
                    source_spans=(),
                    evidence=(),
                )
            )
        return tuple(fragments)

    def _index_container_call(self, node: Node) -> None:
        """Record `values.append(x)` as a write of `x` into `values`."""

        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if (
            function is None
            or arguments is None
            or function.type != "attribute"
            or len(arguments.named_children) != 1
            or arguments.named_children[0].type == "keyword_argument"
        ):
            return
        base = function.child_by_field_name("object")
        attribute = function.child_by_field_name("attribute")
        if (
            base is None
            or attribute is None
            or base.type != "identifier"
            or attribute.text != b"append"
        ):
            return
        self._container_values.setdefault(source_span_from_node(base), []).append(
            (None, arguments.named_children[0])
        )

    def _analyze_subscript(
        self,
        node: Node,
        active_definition_ids: frozenset[str],
        depth: int,
    ) -> tuple[PythonCommandFragment, ...]:
        """Read one element as a value the container was written with.

        `bar = map29039['keyB-29039']` and `param = headers[0]` are how the
        OWASP handlers move a value one step before running it, and both
        stopped this grammar dead: a subscript was not an expression it knew.

        Two shapes are read, and both are the container's own writes rather
        than a guess about its contents. A container built up locally resolves
        to the values written into it -- narrowed to the matching key when the
        read key and every write key are literals, and to all of them when they
        are not. A container that came from a tainted expression resolves to
        that taint, because an element of a container built from a source is no
        less attacker-controlled than the whole.
        """

        base = node.child_by_field_name("value")
        if base is None or base.type != "identifier":
            self._reasons.add("command_subscript_base_not_supported")
            return ()
        use = self._uses_by_span.get(source_span_from_node(base))
        if use is None:
            self._reasons.add("command_identifier_has_no_local_use_fact")
            return ()
        reaching_ids = tuple(sorted(self._reaching_by_use.get(use.use_id, ())))
        if not reaching_ids:
            self._reasons.add("command_identifier_reaching_definition_not_unique")
            return ()
        writes: list[Node] = []
        for definition_id in reaching_ids:
            if definition_id in active_definition_ids:
                self._reasons.add("command_definition_cycle_not_supported")
                return ()
            definition = self._definitions_by_id.get(definition_id)
            if definition is None:
                self._reasons.add("command_definition_missing")
                return ()
            if definition.kind is DefinitionKind.CONTAINER_MUTATION:
                writes.extend(
                    self._selected_writes(node, definition.span, active_definition_ids)
                )
                if self._reasons:
                    return ()
                continue
            if definition.kind is not DefinitionKind.ASSIGNMENT:
                self._reasons.add("command_definition_kind_not_supported")
                return ()
            values = tuple(self._assignment_values.get(definition.span, ()))
            if len(values) != 1:
                self._reasons.add("command_assignment_value_not_unique")
                return ()
            if _is_empty_container_literal(values[0]):
                continue
            # Not a container built here: whatever it is, an element of it is
            # no safer than it is.
            fragments = self._analyze_node(
                values[0], active_definition_ids | {definition_id}, depth + 1
            )
            if self._reasons:
                return ()
            if not fragments or any(
                fragment.kind is not PythonCommandFragmentKind.RAW_TAINT
                for fragment in fragments
            ):
                self._reasons.add("command_subscript_source_not_supported")
                return ()
            return fragments
        if not writes:
            self._reasons.add("command_subscript_has_no_tracked_write")
            return ()
        alternatives = [
            self._analyze_node(write, active_definition_ids, depth + 1)
            for write in writes
        ]
        if self._reasons:
            return ()
        if len(alternatives) == 1:
            return alternatives[0]
        return self._join_alternatives(alternatives)

    def _selected_writes(
        self,
        read: Node,
        base_span: SourceSpan,
        active_definition_ids: frozenset[str],
    ) -> list[Node]:
        """Return the writes at one mutation site the read may observe."""

        entries = self._container_values.get(base_span)
        if not entries:
            self._reasons.add("command_subscript_write_not_tracked")
            return []
        read_key = read.child_by_field_name("subscript")
        read_text = self._literal_key_text(read_key)
        if read_text is None or any(
            self._literal_key_text(key) is None for key, _value in entries
        ):
            # An index this cannot compare -- a name, a slice, a call -- so
            # every write is a value the read may observe.
            return [value for _key, value in entries]
        return [
            value
            for key, value in entries
            if self._literal_key_text(key) == read_text
        ]

    def _literal_key_text(self, node: Node | None) -> str | None:
        if node is None or node.type not in {"string", "integer"}:
            return None
        text = node.text
        if text is None:
            return None
        try:
            value = ast.literal_eval(text.decode("utf-8"))
        except (MemoryError, RecursionError, SyntaxError, ValueError):
            return None
        return repr(value) if isinstance(value, str | int) else None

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
        return self._analyze_use(use.use_id, active_definition_ids, depth)

    def _analyze_use(
        self,
        use_id: str,
        active_definition_ids: frozenset[str],
        depth: int,
    ) -> tuple[PythonCommandFragment, ...]:
        """Resolve one read of a name to the fragments its value can hold."""

        reaching_ids = tuple(sorted(self._reaching_by_use.get(use_id, ())))
        if not reaching_ids:
            self._reasons.add("command_identifier_reaching_definition_not_unique")
            return ()
        alternatives: list[tuple[PythonCommandFragment, ...]] = []
        for definition_id in reaching_ids:
            definition = self._definitions_by_id.get(definition_id)
            if definition is not None and python_span_excluded_by_constant(
                self._function_node, definition.span, self._constant_names
            ):
                # A branch a constant condition rules out did not assign this
                # name, so it is not one of the values the read may see.
                continue
            alternatives.append(
                self._analyze_definition(definition_id, active_definition_ids, depth)
            )
            if self._reasons:
                return ()
        if not alternatives:
            self._reasons.add("command_identifier_reaching_definition_not_unique")
            return ()
        if len(alternatives) == 1:
            return alternatives[0]
        return self._join_alternatives(alternatives)

    def _analyze_definition(
        self,
        definition_id: str,
        active_definition_ids: frozenset[str],
        depth: int,
    ) -> tuple[PythonCommandFragment, ...]:
        if definition_id in active_definition_ids:
            self._reasons.add("command_definition_cycle_not_supported")
            return ()
        definition = self._definitions_by_id.get(definition_id)
        if definition is None:
            self._reasons.add("command_definition_missing")
            return ()
        active = active_definition_ids | {definition_id}
        if definition.kind is DefinitionKind.ASSIGNMENT:
            values = tuple(self._assignment_values.get(definition.span, ()))
            if len(values) != 1:
                self._reasons.add("command_assignment_value_not_unique")
                return ()
            return self._analyze_node(values[0], active, depth + 1)
        if definition.kind is DefinitionKind.ITERATION_TARGET:
            # `for name in values` makes name an element of values, and this
            # grammar has no way to say which element. What it can say is that
            # an element of a wholly tainted iterable is tainted -- the same
            # reading a subscript of one gets, and refused for the same reason
            # when the iterable is anything else, because the element's *text*
            # would then be a guess.
            iterables = tuple(self._iteration_values.get(definition.span, ()))
            if len(iterables) != 1:
                self._reasons.add("command_iteration_value_not_unique")
                return ()
            fragments = self._analyze_node(iterables[0], active, depth + 1)
            if self._reasons:
                return ()
            if not fragments or any(
                fragment.kind is not PythonCommandFragmentKind.RAW_TAINT
                for fragment in fragments
            ):
                self._reasons.add("command_iteration_source_not_supported")
                return ()
            return fragments
        if definition.kind is DefinitionKind.AUGMENTED_ASSIGNMENT:
            # `s += x` is `s = s + x`, and this grammar already knows what `+`
            # means. The left operand is the same name read at the augmentation,
            # which the data flow records as a use of its own, so it resolves
            # through the ordinary reaching-definition path instead of by
            # re-deriving here what reached that point.
            values = tuple(self._augmented_values.get(definition.span, ()))
            if len(values) != 1:
                self._reasons.add("command_assignment_value_not_unique")
                return ()
            target_use = self._uses_by_span.get(definition.span)
            if target_use is None:
                self._reasons.add("command_augmented_target_has_no_use_fact")
                return ()
            return (
                *self._analyze_use(target_use.use_id, active, depth + 1),
                *self._analyze_node(values[0], active, depth + 1),
            )
        self._reasons.add("command_definition_kind_not_supported")
        return ()

    def _join_alternatives(
        self,
        alternatives: list[tuple[PythonCommandFragment, ...]],
    ) -> tuple[PythonCommandFragment, ...]:
        """Combine the values a name may hold when several definitions reach it.

        Two cases are safe and nothing else is.

        Identical alternatives are not really a choice, so they collapse to
        themselves.

        Alternatives that are all static text -- `argStr = "sh -c "` on one
        branch and `argStr = "cmd.exe /c "` on the other -- collapse to one
        fragment that says text is here but not what it says. Which branch ran
        does not change that the command is a literal followed by a value, and
        the caller refuses wherever the exact text matters.

        Anything else is refused, and the refusal that matters is the one where
        the alternatives disagree about taint. Joining `bar = param` with
        `bar = "safe"` toward taint would report a program whose branch never
        takes the tainted arm, and deciding which arm runs is not a grammar
        question -- it means evaluating the condition. `match` support was
        reverted once for exactly this, and the record calls it a
        constant-value gap rather than a control-flow one.
        """

        first = alternatives[0]
        if all(alternative == first for alternative in alternatives[1:]):
            return first
        static_kinds = {
            PythonCommandFragmentKind.STATIC_TEXT,
            PythonCommandFragmentKind.STATIC_TEXT_UNKNOWN,
        }
        if all(
            fragment.kind in static_kinds
            for alternative in alternatives
            for fragment in alternative
        ):
            return (
                PythonCommandFragment(
                    kind=PythonCommandFragmentKind.STATIC_TEXT_UNKNOWN,
                    static_text=None,
                    source_spans=(),
                    evidence=(),
                ),
            )
        tainted = [
            alternative
            for alternative in alternatives
            if any(
                fragment.kind
                in {
                    PythonCommandFragmentKind.RAW_TAINT,
                    PythonCommandFragmentKind.SHLEX_QUOTED_TAINT,
                }
                for fragment in alternative
            )
        ]
        if len(tainted) == 1:
            # `if not param: param = ""` is the shape, and it is in every OWASP
            # handler. The alternative that carries no taint carries no
            # violation either, so the only reading that can produce one is the
            # tainted alternative. Whether that reading is reachable is the
            # path constraint's question, not this one: a constant condition
            # that rules the tainted branch out has already removed it in
            # `_analyze_use`, and one that rules out the path is folded into
            # the formula the solver evaluates.
            return tainted[0]
        self._reasons.add("command_definition_join_not_supported")
        return ()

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
        if target_path in self._source_targets:
            return (
                PythonCommandFragment(
                    kind=PythonCommandFragmentKind.RAW_TAINT,
                    static_text=None,
                    source_spans=(span,),
                    evidence=(),
                ),
            )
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
