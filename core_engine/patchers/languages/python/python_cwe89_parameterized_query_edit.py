"""Bind the request value as a query parameter instead of splicing it into SQL.

    sql = f'SELECT username from USERS where password = \\'{bar}\\''
    cur.execute(sql)
    ->
    cur.execute('SELECT username from USERS where password = ?', (bar,))

The edit is the sink call the finding names, so nothing else in the module
moves; the original `sql` binding stays and may still be read elsewhere, but it
no longer reaches the database. The rebuild is proposed only when it provably
runs the same statement: the executed argument is an f-string, or a name bound
once by one in an earlier statement of the same block; every interpolation is a
quoted plain name (`python_sql_quoted_parameter_template`); no interpolated name
is rebound between the f-string and the call; and the cursor comes from a
declared qmark-style connection (`python_qmark_cursor_receiver`).

What stays different, stated rather than hidden: the value is bound with its
own type. For a `str`, as every request value is, the statement is unchanged; a
value containing a quote no longer ends the literal, which is the vulnerability.
"""

from ....exceptions import AEGisBaseException
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....validation import FileSnapshot
from ....verifiers.contracts import Finding
from .python_call_node_at_span import python_call_node_at_span
from .python_identifier_binding_kind import python_identifier_binding_kind
from .python_identifier_nodes_named import python_identifier_nodes_named
from .python_qmark_cursor_receiver import python_qmark_cursor_receiver
from .python_repair_edit import PythonRepairEdit
from .python_single_block_binding_value import python_single_block_binding_value
from .python_sql_quoted_parameter_template import python_sql_quoted_parameter_template

STRATEGY_ID = "AEGIS.PATCH.PYTHON.CWE-89.PARAMETERIZED-QUERY"
STRATEGY_VERSION = "1.0.0"
TARGET_RULE_IDS = frozenset({"AEGIS.PYTHON.CWE-89.CURSOR-EXECUTE"})


def python_cwe89_parameterized_query_edit(
    snapshot: FileSnapshot,
    finding: Finding,
) -> PythonRepairEdit | None:
    """Return the rebuilt parameterized call, or None."""

    if not isinstance(finding, Finding) or finding.rule_id not in TARGET_RULE_IDS:
        return None
    try:
        tree = parse_valid_python_tree(snapshot.content, snapshot.path, load_python_language())
    except AEGisBaseException:
        return None
    call = python_call_node_at_span(tree.root_node, finding.evidence.sink_span)
    if call is None:
        return None
    function = call.child_by_field_name("function")
    arguments = call.child_by_field_name("arguments")
    scope = call.parent
    while scope is not None and scope.type != "function_definition":
        scope = scope.parent
    if (
        function is None
        or function.type != "attribute"
        or arguments is None
        or arguments.type != "argument_list"
        or arguments.named_child_count != 1
        or scope is None
    ):
        return None
    receiver = function.child_by_field_name("object")
    if receiver is None or receiver.type != "identifier" or not python_qmark_cursor_receiver(scope, receiver, call):
        return None
    template = arguments.named_children[0]
    if template.type == "identifier":
        bound = python_single_block_binding_value(scope, template, call)
        template = bound if bound is not None and bound.type == "string" else None
    if template is None or template.type != "string":
        return None
    rebuilt = python_sql_quoted_parameter_template(snapshot.content, template)
    if rebuilt is None:
        return None
    literal, names = rebuilt
    for name in names:
        if any(
            template.end_byte <= node.start_byte < call.start_byte
            and python_identifier_binding_kind(node) is not None
            for node in python_identifier_nodes_named(scope, name.encode("utf-8"))
        ):
            return None
    callee = snapshot.content[function.start_byte : function.end_byte].decode("utf-8")
    parameters = "(" + ", ".join(names) + ("," if len(names) == 1 else "") + ")"
    return PythonRepairEdit(
        strategy_id=STRATEGY_ID,
        strategy_version=STRATEGY_VERSION,
        target_span=finding.evidence.sink_span,
        replacement_source=f"{callee}({literal}, {parameters})",
        required_import=None,
        rationale=(
            "Bind each request value that was spliced between quotes into the SQL "
            "text as a qmark parameter, on a cursor from a declared qmark-style "
            "connection, so the statement text carries no request value and a "
            "quote in the value cannot end the literal."
        ),
    )
