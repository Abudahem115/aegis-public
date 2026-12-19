"""Propose binding the request value as a query parameter instead of splicing it.

The corpus's vulnerable and safe SQL samples differ in exactly this edit:

    sql = f'SELECT username from USERS where password = \\'{bar}\\''
    cur.execute(sql)                                   # vulnerable

    sql = f'SELECT username from USERS where password = ?'
    cur.execute(sql, (bar,))                           # safe

A parameterized query is a restructuring, which is why this family had no
strategy while repairs were single-expression wraps. It becomes one edit once
the statement text is rebuilt at the call: the sink call is replaced with
`cur.execute('<template with ? placeholders>', (bar,))`. That is the span the
finding already names, so nothing else in the module moves. The original `sql`
binding is left in place and may still be read elsewhere (the corpus prints
it), but it no longer reaches the database.

Every condition below exists because without it the rebuilt call would not
run the same statement:

- the executed argument is an f-string, or a name bound exactly once in the
  function, by an f-string, in a statement that precedes the call in the same
  block. Any other binding means the text at the call may not be that f-string;
- every interpolation is a plain name with no conversion or format spec, and
  sits directly between two single quotes, so it was a SQL string literal. An
  unquoted interpolation (`WHERE id = {n}`) splices SQL syntax, not a value,
  and binding it would change the statement;
- no interpolated name is rebound between the f-string and the call;
- the literal text holds no `?` (it would shift parameter positions) and no
  `{{`/`}}` (the rebuilt literal is not an f-string, so they would change);
- the cursor comes from `<conn>.cursor()` on a connection from a declared
  qmark-style constructor. `?` is the placeholder only for such drivers, so the
  list is explicit and reviewable rather than inferred:
  `sqlite3.connect`, and the corpus helper `helpers.db_sqlite.get_connection`,
  whose body at the pinned commit is `return sqlite3.connect(DB_PATH)`.

What stays different, stated rather than hidden: the value is bound with its
own type. When it is a `str`, as every request value is, the statement is
unchanged. A value containing a quote no longer breaks the statement, and that
is the vulnerability being removed.
"""

from core_engine.patchers.languages.python.python_cwe89_parameterized_query_edit import (
    python_cwe89_parameterized_query_edit,
)
from core_engine.validation import FileSnapshot
from core_engine.verifiers.contracts import Finding

from .repair_proposal import RepairProposal


def python_parameterized_query_repair(
    snapshot: FileSnapshot,
    finding: Finding,
) -> RepairProposal | None:
    """Return the measured proposal for this finding, or None.

    The edit itself is computed in core_engine, where the product repair path
    uses the same function; this wrapper keeps the development strategy id the
    earlier measurement records carry.
    """

    edit = python_cwe89_parameterized_query_edit(snapshot, finding)
    if edit is None:
        return None
    return RepairProposal(
        strategy_id="AEGIS.DEV.PATCH.PYTHON.CWE-89.PARAMETERIZED-QUERY",
        rule_id=finding.rule_id,
        cwe_id=finding.cwe_id,
        target_span=edit.target_span,
        replacement_source=edit.replacement_source,
        required_import=edit.required_import,
        rationale=edit.rationale,
    )
