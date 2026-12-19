"""Give a conditionally bound local a value before any branch can skip it.

    def handle(flag):                 def handle(flag):
        if flag:                          result = None
            result = compute(flag)        if flag:
        return result                         result = compute(flag)
                                          return result

The CWE-457 finding's source is the binding a branch can skip, and its sink the
read reached without it. Binding the name at the start of the function makes
every route pass a binding, which is exactly what the definedness slice checks,
so the re-scan has nothing left to report. The edit spans the function's first
statement through that source identifier, so it stays anchored to the finding's
own evidence.

`None` is a choice, and it is the only one made here: the route that used to
raise UnboundLocalError now carries None onwards. The rationale says so, and the
functional tests and the person approving decide whether that is right. An
augmented assignment (`total += x`) reads the name before binding it, so None
would only move the crash; those, and names declared global or nonlocal, get no
edit.
"""

from tree_sitter import Node

from ....exceptions import AEGisBaseException
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....validation import FileSnapshot
from ....verifiers.contracts import Finding
from .python_enclosing_function_node import python_enclosing_function_node
from .python_identifier_nodes_named import python_identifier_nodes_named
from .python_line_indentation import python_line_indentation
from .python_repair_edit import PythonRepairEdit
from .python_span_between_nodes import python_span_between_nodes

STRATEGY_ID = "AEGIS.PATCH.PYTHON.CWE-457.INITIALIZE-AT-FUNCTION-START"
STRATEGY_VERSION = "1.0.0"
TARGET_RULE_IDS = frozenset({"AEGIS.PYTHON.CWE-457.UNINITIALIZED-READ"})


def python_cwe457_initialize_at_function_start_edit(
    snapshot: FileSnapshot,
    finding: Finding,
) -> PythonRepairEdit | None:
    """Return `name = None` inserted before the function's first statement, or None."""

    if not isinstance(finding, Finding) or finding.rule_id not in TARGET_RULE_IDS:
        return None
    span = finding.evidence.source_span
    try:
        tree = parse_valid_python_tree(snapshot.content, snapshot.path, load_python_language())
    except AEGisBaseException:
        return None
    skipped: Node | None = tree.root_node.named_descendant_for_byte_range(span.start_byte, span.end_byte)
    if skipped is None or skipped.type != "identifier" or (skipped.start_byte, skipped.end_byte) != (span.start_byte, span.end_byte):
        return None
    function = python_enclosing_function_node(skipped)
    body = None if function is None else function.child_by_field_name("body")
    if function is None or body is None or skipped.text is None:
        return None
    statements = [node for node in body.named_children if node.type != "comment"]
    if statements and statements[0].type == "expression_statement" and [
        child.type for child in statements[0].named_children
    ] == ["string"]:
        statements = statements[1:]
    if not statements or statements[0].start_point.row == function.start_point.row:
        return None
    first = statements[0]
    for node in python_identifier_nodes_named(body, skipped.text):
        parent = node.parent
        if parent is None or parent.type in ("global_statement", "nonlocal_statement"):
            return None
        target = parent.child_by_field_name("left") if parent.type == "augmented_assignment" else None
        if target is not None and target.start_byte == node.start_byte:
            return None
    indentation = python_line_indentation(snapshot.content, first.start_byte)
    if indentation is None or skipped.start_byte < first.start_byte:
        return None
    try:
        kept = snapshot.content[first.start_byte : skipped.end_byte].decode("utf-8")
        name = skipped.text.decode("ascii")
    except UnicodeDecodeError:
        return None
    newline = "\r\n" if b"\r\n" in snapshot.content else "\n"
    return PythonRepairEdit(
        strategy_id=STRATEGY_ID,
        strategy_version=STRATEGY_VERSION,
        target_span=python_span_between_nodes(first, skipped),
        replacement_source=f"{name} = None{newline}{indentation}{kept}",
        required_import=None,
        rationale=(
            f"Bind {name} to None at the start of the function, so every route "
            "reaches the read with the name bound. The route that used to raise "
            "UnboundLocalError now carries None onwards; the functional tests "
            "and the person approving decide whether None is the right default."
        ),
    )
