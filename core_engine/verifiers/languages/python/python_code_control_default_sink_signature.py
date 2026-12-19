"""Require the narrow default-namespace eval/exec call using snapshot bytes."""

from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ....validation import FileSnapshot
from ...project_code_execution.code_execution_flow_assessment import (
    CodeExecutionFlowAssessment,
)
from ...project_code_execution.project_code_path_constants import (
    MAX_PROJECT_PREFIX_MODULE_BYTES,
)
from .python_non_comment_named_children import (
    python_non_comment_named_children,
)


def python_code_control_default_sink_signature(
    snapshot: FileSnapshot,
    assessment: CodeExecutionFlowAssessment,
) -> bool:
    if len(snapshot.content) > MAX_PROJECT_PREFIX_MODULE_BYTES:
        return False
    span = assessment.flow.sink_span
    tree = parse_valid_python_tree(
        snapshot.content, snapshot.path, load_python_language()
    )
    call = tree.root_node.descendant_for_byte_range(span.start_byte, span.end_byte)
    if call is None or call.type != "call" or source_span_from_node(call) != span:
        return False
    target = call.child_by_field_name("function")
    arguments = call.child_by_field_name("arguments")
    if target is None or arguments is None or target.type != "identifier":
        return False
    if snapshot.content[target.start_byte : target.end_byte] not in {b"eval", b"exec"}:
        return False
    operands = python_non_comment_named_children(arguments)
    return (
        len(operands) == 1
        and not operands[0].is_extra
        and operands[0].type
        not in {"keyword_argument", "list_splat", "dictionary_splat"}
        and source_span_from_node(operands[0]) == assessment.sink_argument_span
    )
