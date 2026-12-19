"""Hold a file the CWE-772 finding names in a `with` block.

    def handle(path):                 def handle(path):
        f = open(path)                    with open(path) as f:
        data = f.read()                       data = f.read()
        return data                           return data

The file is then closed on every route out of the block, including a return
and an exception, which is what the release slice checks. The block runs from
the binding to the end of the block it sits in, so every later statement that
can still see the name is inside it.

The rewrite is refused whenever the file could outlive the block:

- any use of the name that is not `name.<attribute>` -- returning it, passing
  it, storing it, rebinding it;
- any use outside the new block, a nested function, lambda or class inside it,
  or a `yield`, which suspends with the file open;
- a multi-line string inside it, whose text re-indenting would change.

Only `open` and `io.open` are rewritten. A socket is a context manager too, but
the engine cannot yet conclude on `with socket.socket()`, and a sqlite3
connection's `with` commits rather than closes, so neither gets an edit.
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

STRATEGY_ID = "AEGIS.PATCH.PYTHON.CWE-772.WITH-STATEMENT"
STRATEGY_VERSION = "1.0.0"
TARGET_RULE_IDS = frozenset({"AEGIS.PYTHON.CWE-772.RESOURCE-RELEASE"})
FILE_OPENERS = frozenset({("open",), ("io", "open")})
_ESCAPING_NODES = frozenset(
    {
        "function_definition",
        "lambda",
        "class_definition",
        "yield",
        "global_statement",
        "nonlocal_statement",
    }
)
_INDENT = "    "


def python_cwe772_with_statement_edit(
    snapshot: FileSnapshot,
    finding: Finding,
) -> PythonRepairEdit | None:
    """Return the binding and the rest of its block rewritten as `with`, or None."""

    if (
        not isinstance(finding, Finding)
        or finding.rule_id not in TARGET_RULE_IDS
        or finding.evidence.source_target_path not in FILE_OPENERS
    ):
        return None
    sink = finding.evidence.sink_span
    source = finding.evidence.source_span
    try:
        tree = parse_valid_python_tree(snapshot.content, snapshot.path, load_python_language())
    except AEGisBaseException:
        return None
    binding = tree.root_node.named_descendant_for_byte_range(sink.start_byte, sink.end_byte)
    while binding is not None and binding.type != "assignment" and (binding.start_byte, binding.end_byte) == (
        sink.start_byte,
        sink.end_byte,
    ):
        binding = binding.named_children[0] if binding.named_children else None
    if binding is None or binding.type != "assignment":
        return None
    name = binding.child_by_field_name("left")
    value = binding.child_by_field_name("right")
    statement = binding.parent
    block = None if statement is None else statement.parent
    if (
        name is None
        or name.type != "identifier"
        or name.text is None
        or value is None
        or (value.start_byte, value.end_byte) != (source.start_byte, source.end_byte)
        or binding.child_by_field_name("type") is not None
        or statement is None
        or statement.type != "expression_statement"
        or statement.named_child_count != 1
        or block is None
        or block.type != "block"
    ):
        return None
    function = python_enclosing_function_node(statement)
    siblings = block.named_children
    index = next((i for i, node in enumerate(siblings) if node.start_byte == statement.start_byte), None)
    rest = [] if index is None else siblings[index + 1 :]
    if (
        function is None
        or not any(node.type != "comment" for node in rest)
        or rest[0].start_point.row == statement.end_point.row
    ):
        return None
    region_end = rest[-1].end_byte
    for use in python_identifier_nodes_named(function, name.text):
        if use.start_byte == name.start_byte:
            continue
        parent = use.parent
        target = None if parent is None or parent.type != "attribute" else parent.child_by_field_name("object")
        if (
            not statement.end_byte <= use.start_byte < region_end
            or target is None
            or target.start_byte != use.start_byte
            or target.end_byte != use.end_byte
        ):
            return None
    pending: list[Node] = list(rest)
    while pending:
        node = pending.pop()
        if node.type in _ESCAPING_NODES or (node.type == "string" and node.start_point.row != node.end_point.row):
            return None
        pending.extend(node.named_children)
    indentation = python_line_indentation(snapshot.content, statement.start_byte)
    if indentation is None:
        return None
    try:
        opener = snapshot.content[value.start_byte : value.end_byte].decode("utf-8")
        body = snapshot.content[rest[0].start_byte : region_end].decode("utf-8")
        variable = name.text.decode("ascii")
    except UnicodeDecodeError:
        return None
    lines = body.splitlines(keepends=True)
    if any("\t" in line[: len(line) - len(line.lstrip())] for line in lines):
        return None
    newline = "\r\n" if b"\r\n" in snapshot.content else "\n"
    indented = indentation + _INDENT + lines[0] + "".join(
        _INDENT + line if line.strip() else line for line in lines[1:]
    )
    return PythonRepairEdit(
        strategy_id=STRATEGY_ID,
        strategy_version=STRATEGY_VERSION,
        target_span=python_span_between_nodes(statement, rest[-1]),
        replacement_source=f"with {opener} as {variable}:{newline}{indented}",
        required_import=None,
        rationale=(
            f"Hold the file in a with block from where {variable} is opened to "
            "the end of its block, so it is closed on every route out, including "
            "a return or an exception. Every later use of the name is an "
            "attribute of it inside the block, so nothing uses the file after "
            "it is closed."
        ),
    )
