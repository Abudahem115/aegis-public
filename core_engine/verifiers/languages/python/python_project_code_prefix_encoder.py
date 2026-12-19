"""Strict source-backed forward prefixes with one correlated input string."""

import ast
from dataclasses import replace
from hashlib import sha256

from tree_sitter import Node, Tree

from ....parsers import ProjectModule, SourceSpan
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ....validation import FileSnapshot
from ...interprocedural import InterproceduralFlow
from ...interprocedural_multihop import InterproceduralDirection
from ...project_code_execution.code_execution_evidence_status import (
    CodeExecutionEvidenceStatus,
)
from ...project_code_execution.code_execution_flow_assessment import (
    CodeExecutionFlowAssessment,
)
from ...project_code_execution.project_code_path_constants import (
    MAX_PROJECT_PREFIX_MODULE_BYTES,
    MAX_PROJECT_PREFIX_NESTING,
    MAX_PROJECT_PREFIX_PREDICATES,
    MAX_PROJECT_PREFIX_STATEMENTS,
    MAX_PROJECT_PREFIX_STRING_BYTES,
    MAX_PROJECT_PREFIX_SUBSTITUTIONS,
    PROJECT_CODE_PATH_LIMITATIONS,
    PROJECT_CODE_PATH_PROFILE,
    PROJECT_CODE_PATH_SCHEMA,
)
from ...project_code_execution.project_code_path_constraint import (
    ProjectCodePathConstraint,
)
from ...project_code_execution.project_code_path_constraint_id import (
    project_code_path_constraint_id,
)
from ...project_code_execution.project_prefix_frame import ProjectPrefixFrame
from ...project_code_execution.project_prefix_predicate import ProjectPrefixPredicate
from ...project_code_execution.project_prefix_substitution import (
    ProjectPrefixSubstitution,
)
from .python_function_entry_prefix_limitation import (
    python_function_entry_prefix_limitation,
)
from .python_non_comment_named_children import python_non_comment_named_children
from .python_project_prefix_unsupported import PythonProjectPrefixUnsupported


class PythonProjectCodePrefixEncoder:
    """Native trees live only in this private per-assessment analysis session."""

    def __init__(
        self,
        modules: tuple[tuple[FileSnapshot, ProjectModule], ...],
        mapping: InterproceduralFlow,
        assessment: CodeExecutionFlowAssessment,
        evidence_id: str,
    ) -> None:
        self._modules = {
            module.module_id: (snapshot, module) for snapshot, module in modules
        }
        self._mapping = mapping
        self._assessment = assessment
        self._trace = assessment.flow
        self._evidence_id = evidence_id
        self._trees: dict[str, Tree] = {}
        self._content = b""
        self._module_id = ""
        self._statements = 0
        self._frames: list[ProjectPrefixFrame] = []
        self._predicates: list[ProjectPrefixPredicate] = []
        self._substitutions: list[ProjectPrefixSubstitution] = []
        self._symbol = (
            "source_"
            + sha256(
                f"{assessment.source_sha256}:{self._trace.source_module_id}:{self._trace.source_definition_id}:{self._trace.source_span.start_byte}:{self._trace.source_span.end_byte}".encode()
            ).hexdigest()
        )

    def build(self) -> ProjectCodePathConstraint:
        reasons: tuple[str, ...] = ()
        try:
            self._encode()
        except PythonProjectPrefixUnsupported as exc:
            reasons = (str(exc),)
        constraint = ProjectCodePathConstraint(
            PROJECT_CODE_PATH_SCHEMA,
            PROJECT_CODE_PATH_PROFILE,
            "",
            self._evidence_id,
            self._trace.flow_id,
            self._symbol,
            tuple(self._frames),
            tuple(self._substitutions),
            tuple(self._predicates),
            reasons,
            PROJECT_CODE_PATH_LIMITATIONS,
        )
        return replace(
            constraint, constraint_id=project_code_path_constraint_id(constraint)
        )

    def _encode(self) -> None:
        trace = self._trace
        if self._assessment.status is not CodeExecutionEvidenceStatus.IDENTITY_BOUND:
            raise PythonProjectPrefixUnsupported("code_operand_identity_not_bound")
        if trace.source_definition_id == "<module>":
            raise PythonProjectPrefixUnsupported("module_source_prefix_not_modeled")
        if trace.intrinsic_uncertainty_reasons:
            raise PythonProjectPrefixUnsupported("upstream_intrinsic_uncertainty")
        if set(trace.semantic_uncertainty_reasons) - {"DYNAMIC_CODE_EXECUTION"}:
            raise PythonProjectPrefixUnsupported("upstream_semantic_uncertainty")
        if any(
            hop.direction is not InterproceduralDirection.CALLER_TO_CALLEE
            for hop in trace.call_chain.hops
        ):
            raise PythonProjectPrefixUnsupported("return_flow_prefix_not_modeled")
        environment: dict[str, tuple[str, str]] = {}
        current = (trace.source_module_id, trace.source_definition_id)
        incoming: str | None = None
        for hop in trace.call_chain.hops:
            if current != (hop.from_module_id, hop.from_definition_id):
                raise PythonProjectPrefixUnsupported("noncontiguous_forward_context")
            function, call = self._frame(
                *current, hop.call_site_span, incoming, environment
            )
            arguments = call.child_by_field_name("arguments")
            if arguments is None:
                raise PythonProjectPrefixUnsupported("call_arguments_missing")
            # All explicitly evaluated operands must have exact neutral bindings.
            bindings = tuple(
                item
                for item in self._mapping.bindings
                if (
                    item.caller_module_id == hop.from_module_id
                    and item.caller_definition_id == hop.from_definition_id
                    and item.callee_module_id == hop.to_module_id
                    and item.callee_definition_id == hop.to_definition_id
                    and item.call_span == hop.call_site_span
                )
            )
            if any(
                item.caller_module_id == hop.from_module_id
                and item.call_span == hop.call_site_span
                for item in self._mapping.uncertainties
            ):
                raise PythonProjectPrefixUnsupported("call_mapping_partial")
            if len(bindings) != len(python_non_comment_named_children(arguments)):
                raise PythonProjectPrefixUnsupported(
                    "explicit_argument_binding_not_exhaustive"
                )
            next_environment: dict[str, tuple[str, str]] = {}
            for binding in bindings:
                if len(self._substitutions) >= MAX_PROJECT_PREFIX_SUBSTITUTIONS:
                    raise PythonProjectPrefixUnsupported(
                        "prefix_substitution_budget_exceeded"
                    )
                argument = self._find(function, binding.argument_span)
                value = self._value(argument, environment)
                next_environment[binding.parameter_name] = value
                self._substitutions.append(
                    ProjectPrefixSubstitution(hop.hop_id, binding, *value)
                )
            environment = next_environment
            current = (hop.to_module_id, hop.to_definition_id)
            incoming = hop.hop_id
        if current != (trace.sink_module_id, trace.sink_definition_id):
            raise PythonProjectPrefixUnsupported("terminal_context_not_bound")
        function, terminal_call = self._frame(
            *current, trace.sink_span, incoming, environment
        )
        arguments = terminal_call.child_by_field_name("arguments")
        operands = (
            () if arguments is None else python_non_comment_named_children(arguments)
        )
        if len(operands) != 1 or operands[0].type in {
            "keyword_argument",
            "list_splat",
            "dictionary_splat",
        }:
            raise PythonProjectPrefixUnsupported("terminal_call_context_not_modeled")
        operand = self._assessment.sink_argument_span
        if operand is None or self._value(
            self._find(function, operand), environment
        ) != ("source", self._symbol):
            raise PythonProjectPrefixUnsupported("terminal_value_not_bound_to_source")

    def _frame(
        self,
        module_id: str,
        definition_id: str,
        call_span: SourceSpan,
        incoming: str | None,
        environment: dict[str, tuple[str, str]],
    ) -> tuple[Node, Node]:
        snapshot, module = self._modules[module_id]
        if len(snapshot.content) > MAX_PROJECT_PREFIX_MODULE_BYTES:
            raise PythonProjectPrefixUnsupported("prefix_module_byte_budget_exceeded")
        self._content = snapshot.content
        self._module_id = module_id
        tree = self._trees.get(module_id)
        if tree is None:
            tree = parse_valid_python_tree(
                snapshot.content, snapshot.path, load_python_language()
            )
            self._trees[module_id] = tree
        definitions = tuple(
            item
            for item in module.parsed_module.definitions
            if item.definition_id == definition_id
        )
        if len(definitions) != 1:
            raise PythonProjectPrefixUnsupported("prefix_function_not_unique")
        function = self._find(
            tree.root_node, definitions[0].span, "function_definition"
        )
        entry_limitation = python_function_entry_prefix_limitation(function)
        if entry_limitation is not None:
            raise PythonProjectPrefixUnsupported(entry_limitation)
        body = function.child_by_field_name("body")
        if body is None:
            raise PythonProjectPrefixUnsupported("prefix_function_body_missing")
        call = self._find(function, call_span, "call")
        self._frames.append(
            ProjectPrefixFrame(
                module_id,
                definition_id,
                snapshot.sha256,
                definitions[0].span,
                call_span,
                incoming,
            )
        )
        self._block(body, call_span, environment, 0)
        return function, call

    def _find(self, root: Node, span: SourceSpan, kind: str | None = None) -> Node:
        pending = [root]
        found: list[Node] = []
        while pending:
            node = pending.pop()
            if node.start_byte > span.start_byte or node.end_byte < span.end_byte:
                continue
            if (
                node.start_byte == span.start_byte
                and node.end_byte == span.end_byte
                and (kind is None or node.type == kind)
            ):
                found.append(node)
            pending.extend(reversed(node.named_children))
        # Expression wrappers may share a span; prefer their unique innermost node.
        if kind is None and found:
            minimum = min(node.child_count for node in found)
            found = [node for node in found if node.child_count == minimum]
        if len(found) != 1:
            raise PythonProjectPrefixUnsupported("prefix_syntax_not_unique")
        return found[0]

    def _contains(self, node: Node, span: SourceSpan) -> bool:
        return node.start_byte <= span.start_byte and span.end_byte <= node.end_byte

    def _block(
        self,
        block: Node,
        target: SourceSpan,
        environment: dict[str, tuple[str, str]],
        depth: int,
    ) -> None:
        if depth > MAX_PROJECT_PREFIX_NESTING:
            raise PythonProjectPrefixUnsupported("prefix_nesting_budget_exceeded")
        for statement in python_non_comment_named_children(block):
            self._statements += 1
            if self._statements > MAX_PROJECT_PREFIX_STATEMENTS:
                raise PythonProjectPrefixUnsupported("prefix_statement_budget_exceeded")
            contains = self._contains(statement, target)
            if contains and statement.type == "if_statement":
                return self._branch(statement, target, environment, depth)
            children = python_non_comment_named_children(statement)
            expression = (
                children[0]
                if statement.type in {"expression_statement", "return_statement"}
                and len(children) == 1
                else statement
            )
            if contains:
                selected = (
                    expression.child_by_field_name("right")
                    if expression.type == "assignment"
                    else expression
                )
                if (
                    selected is not None
                    and selected.type == "call"
                    and source_span_from_node(selected) == target
                ):
                    return
                raise PythonProjectPrefixUnsupported(
                    "selected_call_evaluation_order_not_modeled"
                )
            if statement.type == "return_statement":
                # In particular, `return 'text'` is not a harmless string statement.
                raise PythonProjectPrefixUnsupported("prefix_terminated_before_call")
            if expression.type == "assignment":
                left = expression.child_by_field_name("left")
                right = expression.child_by_field_name("right")
                if (
                    left is None
                    or right is None
                    or left.type != "identifier"
                    or expression.child_by_field_name("type") is not None
                ):
                    raise PythonProjectPrefixUnsupported(
                        "prefix_assignment_not_modeled"
                    )
                environment[self._text(left)] = self._value(right, environment)
            elif statement.type == "pass_statement":
                continue
            elif expression.type == "string":
                self._value(expression, environment)
            else:
                raise PythonProjectPrefixUnsupported(
                    "preceding_statement_not_modeled:" + statement.type
                )
        raise PythonProjectPrefixUnsupported("selected_call_not_in_prefix")

    def _branch(
        self,
        statement: Node,
        target: SourceSpan,
        environment: dict[str, tuple[str, str]],
        depth: int,
    ) -> None:
        # Tree-sitter exposes every elif/else as an ordered alternative field.
        # A late selected branch requires all earlier conditions to be false.
        clauses = (statement, *statement.children_by_field_name("alternative"))
        for index, clause in enumerate(clauses):
            if index:
                self._statements += 1
                if self._statements > MAX_PROJECT_PREFIX_STATEMENTS:
                    raise PythonProjectPrefixUnsupported(
                        "prefix_statement_budget_exceeded"
                    )
            if clause.type == "else_clause":
                children = python_non_comment_named_children(clause)
                if (
                    len(children) == 1
                    and children[0].type == "block"
                    and self._contains(children[0], target)
                ):
                    return self._block(children[0], target, environment, depth + 1)
                raise PythonProjectPrefixUnsupported("prefix_else_shape_not_modeled")
            if clause.type not in {"if_statement", "elif_clause"}:
                raise PythonProjectPrefixUnsupported("prefix_branch_shape_not_modeled")
            condition = clause.child_by_field_name("condition")
            consequence = clause.child_by_field_name("consequence")
            if condition is None or consequence is None:
                raise PythonProjectPrefixUnsupported(
                    "prefix_condition_shape_not_modeled"
                )
            if self._contains(condition, target):
                raise PythonProjectPrefixUnsupported(
                    "condition_call_prefix_not_modeled"
                )
            selected = self._contains(consequence, target)
            self._condition(condition, environment, selected)
            if selected:
                return self._block(consequence, target, environment, depth + 1)
        raise PythonProjectPrefixUnsupported("selected_call_not_in_branch")

    def _text(self, node: Node) -> str:
        return self._content[node.start_byte : node.end_byte].decode("utf-8")

    def _value(
        self, node: Node, environment: dict[str, tuple[str, str]], depth: int = 0
    ) -> tuple[str, str]:
        if depth > MAX_PROJECT_PREFIX_NESTING:
            raise PythonProjectPrefixUnsupported("prefix_value_nesting_budget_exceeded")
        children = python_non_comment_named_children(node)
        if node.type == "parenthesized_expression" and len(children) == 1:
            return self._value(children[0], environment, depth + 1)
        if node.type == "identifier" and self._text(node) in environment:
            return environment[self._text(node)]
        if node.type == "string":
            if node.end_byte - node.start_byte > MAX_PROJECT_PREFIX_STRING_BYTES:
                raise PythonProjectPrefixUnsupported("prefix_string_budget_exceeded")
            try:
                literal: object = ast.literal_eval(self._text(node))
            except (ValueError, SyntaxError):
                raise PythonProjectPrefixUnsupported(
                    "prefix_literal_not_modeled"
                ) from None
            if isinstance(literal, str):
                if not literal.isascii():
                    raise PythonProjectPrefixUnsupported(
                        "prefix_non_ascii_literal_not_modeled"
                    )
                return ("literal", literal)
        if (
            node.type == "call"
            and self._module_id == self._trace.source_module_id
            and source_span_from_node(node) == self._trace.source_span
        ):
            arguments = node.child_by_field_name("arguments")
            if arguments is None:
                raise PythonProjectPrefixUnsupported("input_arguments_missing")
            values = python_non_comment_named_children(arguments)
            if len(values) > 1 or any(
                value.type != "string"
                or self._value(value, environment, depth + 1)[0] != "literal"
                for value in values
            ):
                raise PythonProjectPrefixUnsupported("input_prompt_effects_not_modeled")
            return ("source", self._symbol)
        raise PythonProjectPrefixUnsupported("prefix_value_not_modeled:" + node.type)

    def _condition(
        self,
        node: Node,
        environment: dict[str, tuple[str, str]],
        expected: bool,
        depth: int = 0,
    ) -> None:
        if depth > MAX_PROJECT_PREFIX_NESTING:
            raise PythonProjectPrefixUnsupported(
                "prefix_condition_nesting_budget_exceeded"
            )
        children = python_non_comment_named_children(node)
        if (
            node.type in {"parenthesized_expression", "not_operator"}
            and len(children) == 1
        ):
            return self._condition(
                children[0],
                environment,
                not expected if node.type == "not_operator" else expected,
                depth + 1,
            )
        kind = "constant"
        text = ""
        constant: bool | None = None
        if node.type in {"true", "false"}:
            constant = node.type == "true"
        elif node.type == "comparison_operator" and len(children) == 2:
            operators = tuple(
                child.type for child in node.children if not child.is_named
            )
            if operators not in {("==",), ("!=",)}:
                raise PythonProjectPrefixUnsupported("prefix_comparison_not_modeled")
            left, right = (self._value(child, environment) for child in children)
            if left[0] == right[0]:
                constant = left == right
            elif {left[0], right[0]} == {"source", "literal"}:
                kind = "source_equals"
                text = left[1] if left[0] == "literal" else right[1]
            else:
                raise PythonProjectPrefixUnsupported(
                    "prefix_comparison_types_not_modeled"
                )
            if operators == ("!=",):
                expected = not expected
        else:
            raise PythonProjectPrefixUnsupported(
                "prefix_condition_not_modeled:" + node.type
            )
        if len(self._predicates) >= MAX_PROJECT_PREFIX_PREDICATES:
            raise PythonProjectPrefixUnsupported("prefix_predicate_budget_exceeded")
        self._predicates.append(
            ProjectPrefixPredicate(
                len(self._frames) - 1,
                self._module_id,
                source_span_from_node(node),
                kind,
                text,
                constant,
                expected,
            )
        )
