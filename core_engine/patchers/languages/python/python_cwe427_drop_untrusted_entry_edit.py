"""Remove the import search path entry an outside value chose.

    name = input()                    name = input()
    sys.path.append(name)             pass

Nothing done to a directory name stops the import system searching it, which
is why the CWE-427 slice has no neutralizer: an entry is safe only when the
program chose it. So there is no value to rewrite. The one edit that removes
the weakness is removing the entry, and the directory a plugin loader needs has
to be written by a person as a fixed, program-owned path.

This changes what the program does, on purpose. The rationale says so, and a
program whose tests rely on the entry stops at the functional tests, the same
way the CWE-94 containment does. Only a mutation that is a whole statement is
removed -- `sys.path.append` returns None, so nothing reads its value -- and
only the three mutations the rule proves.
"""

from ....exceptions import AEGisBaseException
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....validation import FileSnapshot
from ....verifiers.contracts import Finding
from .python_call_node_at_span import python_call_node_at_span
from .python_repair_edit import PythonRepairEdit

STRATEGY_ID = "AEGIS.PATCH.PYTHON.CWE-427.DROP-UNTRUSTED-ENTRY"
STRATEGY_VERSION = "1.0.0"
TARGET_RULE_IDS = frozenset({"AEGIS.PYTHON.CWE-427.SYS-PATH"})
SEARCH_PATH_MUTATIONS = frozenset(
    {("sys", "path", "append"), ("sys", "path", "insert"), ("sys", "path", "extend")}
)


def python_cwe427_drop_untrusted_entry_edit(
    snapshot: FileSnapshot,
    finding: Finding,
) -> PythonRepairEdit | None:
    """Return `pass` in place of the mutating statement, or None."""

    if (
        not isinstance(finding, Finding)
        or finding.rule_id not in TARGET_RULE_IDS
        or finding.evidence.sink_target_path not in SEARCH_PATH_MUTATIONS
    ):
        return None
    sink = finding.evidence.sink_span
    try:
        tree = parse_valid_python_tree(snapshot.content, snapshot.path, load_python_language())
    except AEGisBaseException:
        return None
    call = python_call_node_at_span(tree.root_node, sink)
    statement = None if call is None else call.parent
    if (
        statement is None
        or statement.type != "expression_statement"
        or (statement.start_byte, statement.end_byte) != (sink.start_byte, sink.end_byte)
    ):
        return None
    return PythonRepairEdit(
        strategy_id=STRATEGY_ID,
        strategy_version=STRATEGY_VERSION,
        target_span=sink,
        replacement_source="pass",
        required_import=None,
        rationale=(
            "Remove the import search path entry whose directory comes from "
            "outside the program. No treatment of a directory name makes it "
            "safe to search; only a path the program itself chose is. This "
            "changes behavior on purpose: if the program needs a plugin "
            "directory, a person writes it as a fixed path, and the functional "
            "tests show whether the program relied on this entry."
        ),
    )
