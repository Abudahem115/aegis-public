"""One live-tree session proving text through all local reaching definitions."""

import ast

from tree_sitter import Node

from ....exceptions import VerifierResourceLimitError
from ....parsers import ProjectModule, SourceSpan
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...data_flow import DataFlowCompleteness, DefinitionKind, FunctionDataFlow
from ...process_execution.limits import MAX_PROCESS_SYNTAX_NODES_PER_FUNCTION
from ...process_operand_types.constants import (
    MAX_OPERAND_TYPE_DEPTH,
    MAX_OPERAND_TYPE_STEPS,
)
from .python_non_comment_named_children import python_non_comment_named_children
from .python_tracking_builtin_call_is_trusted import (
    python_tracking_builtin_call_is_trusted,
)


class PythonProcessOperandTypeAnalyzer:
    """Internal owned-input helper. No Node leaves its enclosing Tree session."""

    def __init__(
        self,
        content: bytes,
        module: ProjectModule,
        function: Node,
        flow: FunctionDataFlow,
    ) -> None:
        self.content = content
        self.module = module
        self.flow = flow
        self.steps = 0
        self.definition_ids: set[str] = set()
        self.spans: set[SourceSpan] = set()
        self.reasons: set[str] = set()
        self.nodes: dict[SourceSpan, Node] = {}
        self.definitions = {item.definition_id: item for item in flow.definitions}
        self.reaching: dict[str, set[str]] = {}
        for relation in flow.reaching_definitions:
            self.reaching.setdefault(relation.use_id, set()).add(relation.definition_id)
        body = function.child_by_field_name("body")
        pending = [] if body is None else [body]
        count = 0
        while pending:
            node = pending.pop()
            count += 1
            if count > MAX_PROCESS_SYNTAX_NODES_PER_FUNCTION:
                raise VerifierResourceLimitError(
                    "Process operand type syntax budget exceeded."
                )
            if node.type in {"function_definition", "class_definition", "lambda"}:
                continue
            self.nodes[source_span_from_node(node)] = node
            pending.extend(reversed(python_non_comment_named_children(node)))

    def prove(
        self, node: Node, active: frozenset[str] = frozenset(), depth: int = 0
    ) -> bool:
        self.steps += 1
        if depth > MAX_OPERAND_TYPE_DEPTH or self.steps > MAX_OPERAND_TYPE_STEPS:
            self.reasons.add("local_text_proof_budget_exceeded")
            return False
        span = source_span_from_node(node)
        self.spans.add(span)
        children = python_non_comment_named_children(node)
        if node.type == "parenthesized_expression" and len(children) == 1:
            return self.prove(children[0], active, depth + 1)
        if node.type == "string":
            if node.end_byte - node.start_byte > 65_536:
                self.reasons.add("literal_type_budget_exceeded")
                return False
            try:
                value: object = ast.literal_eval(
                    self.content[node.start_byte : node.end_byte].decode("utf-8")
                )
            except (SyntaxError, ValueError):
                value = None
            if type(value) is str:
                return True
        if node.type == "call":
            function = node.child_by_field_name("function")
            arguments = node.child_by_field_name("arguments")
            if (
                function is not None
                and function.type == "identifier"
                and self.content[function.start_byte : function.end_byte] == b"input"
                and arguments is not None
                and len(python_non_comment_named_children(arguments)) <= 1
                and all(
                    argument.type == "string"
                    for argument in python_non_comment_named_children(arguments)
                )
                and python_tracking_builtin_call_is_trusted(
                    self.module,
                    self.flow.definition_id,
                    span,
                    ("input",),
                )
            ):
                return True
        if node.type == "binary_operator":
            left, right = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            )
            if (
                left is not None
                and right is not None
                and self.content[left.end_byte : right.start_byte].strip() == b"+"
            ):
                return self.prove(left, active, depth + 1) and self.prove(
                    right, active, depth + 1
                )
        if node.type == "identifier":
            return self.identifier(node, active, depth)
        self.reasons.add("expression_type_not_proven:" + node.type)
        return False

    def identifier(self, node: Node, active: frozenset[str], depth: int) -> bool:
        if self.flow.completeness is not DataFlowCompleteness.COMPLETE:
            self.reasons.add("unsupported_local_dataflow")
            return False
        span = source_span_from_node(node)
        name = self.content[node.start_byte : node.end_byte].decode("utf-8")
        uses = tuple(
            item for item in self.flow.uses if item.span == span and item.name == name
        )
        if len(uses) != 1 or not self.reaching.get(uses[0].use_id):
            self.reasons.add("reaching_definition_inventory_not_proven")
            return False
        complete = True
        for identifier in sorted(self.reaching[uses[0].use_id]):
            self.definition_ids.add(identifier)
            definition = self.definitions[identifier]
            left = self.nodes.get(definition.span)
            assignment = None if left is None else left.parent
            if (
                identifier in active
                or definition.kind is not DefinitionKind.ASSIGNMENT
                or left is None
                or left.type != "identifier"
                or assignment is None
                or assignment.type != "assignment"
                or assignment.child_by_field_name("left") != left
                or assignment.child_by_field_name("type") is not None
            ):
                self.reasons.add(
                    "reaching_definition_type_not_proven:" + definition.kind.value
                )
                complete = False
                continue
            right = assignment.child_by_field_name("right")
            if right is None or not self.prove(right, active | {identifier}, depth + 1):
                complete = False
        return complete
