# ruff: noqa: S608
"""SQL injection: the corpus draws the line, and the parser names the sink.

A safe OWASP sample writes `password = ?` and hands the value to the driver; a
vulnerable one interpolates it into the statement. There is no neutralizer to
recognise between those two -- the difference is whether any taint is in the
statement text at all, which is what a taint rule answers. So the slice can
only conclude `no_recognized_sql_neutralization`, and a parameterized query is
not "cleared" but never a candidate.

The part that needed building is the sink. `os.system` is the same path in
every program; `cur.execute(sql)` records whatever the author named the
variable. The parser resolves it to `('<db-cursor>', 'execute')` when the
receiver is a name bound once from a `.cursor()` call and never rebound --
beside the resolution `import os` already gets, because a recorded flow must
name a call the parser saw *and* a sink the policy declared, and only a
resolution that happens before either check can satisfy both.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, create_project_module
from core_engine.parsers.languages.python.load_python_language import (
    load_python_language,
)
from core_engine.parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from core_engine.parsers.languages.python.python_cursor_names import (
    python_cursor_names,
)
from core_engine.parsers.languages.python.python_db_cursor_target import (
    PYTHON_DB_CURSOR_EXECUTE_TARGET,
)
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.project_verification import (
    PythonProjectVerificationConfig,
)
from local.cli.cli_default_project_verification_config import (
    cli_default_project_verification_config,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.create_default_language_registry import create_default_language_registry

_RULE = "AEGIS.PYTHON.CWE-89.CURSOR-EXECUTE"

_HEAD = (
    "from flask import request\n\n\ndef handle():\n"
    "    param = request.form.get('q')\n"
    "    con = get_connection()\n    cur = con.cursor()\n"
)


def _snapshot(source: str) -> FileSnapshot:
    payload = source.encode("utf-8")
    return FileSnapshot(
        path="app.py",
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([line for line in source.split("\n") if line.strip()]),
        sha256=hashlib.sha256(payload).hexdigest(),
    )


def _findings(
    source: str,
    config: PythonProjectVerificationConfig | None = None,
) -> list[str]:
    snapshot = _snapshot(source)
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    result = PythonProjectVerifier(
        config or cli_development_project_verification_config()
    ).analyze(((snapshot, module),))
    inner = result.verification_result
    return [] if inner is None else sorted(f.rule_id for f in inner.findings)


def _target_paths(source: str) -> list[tuple[str, ...] | None]:
    snapshot = _snapshot(source)
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    return [call.target_path for call in module.parsed_module.calls]


class CursorIdentityTests(unittest.TestCase):
    def test_a_name_bound_once_from_a_cursor_call_is_a_cursor(self) -> None:
        source = "def h():\n    con = get()\n    cur = con.cursor()\n"
        tree = parse_valid_python_tree(
            source.encode("utf-8"), "t.py", load_python_language()
        )
        self.assertEqual(
            frozenset({"cur"}),
            python_cursor_names(tree.root_node.named_children[0]),
        )

    def test_the_parser_resolves_such_a_call_for_every_program(self) -> None:
        """The whole point: one path where the source has the author's name."""

        self.assertIn(
            PYTHON_DB_CURSOR_EXECUTE_TARGET,
            _target_paths(
                "def h():\n    con = get()\n    cur = con.cursor()\n"
                "    cur.execute('x')\n"
            ),
        )

    def test_a_method_on_anything_else_keeps_its_own_path(self) -> None:
        """Not every object with an `execute` method is a database cursor."""

        paths = _target_paths("def h():\n    thing = make()\n    thing.execute('x')\n")
        self.assertIn(("thing", "execute"), paths)
        self.assertNotIn(PYTHON_DB_CURSOR_EXECUTE_TARGET, paths)

    def test_another_receiver_beside_a_cursor_keeps_its_own_path(self) -> None:
        """The resolution is per name, not per function.

        A handler that holds a cursor may hold other objects too, and one of
        them having an `execute` method does not make it a database cursor.
        """

        paths = _target_paths(
            "def h():\n    cur = con.cursor()\n    other = make()\n"
            "    other.execute('x')\n"
        )
        self.assertIn(("other", "execute"), paths)

    def test_a_name_from_some_other_method_is_not_a_cursor(self) -> None:
        """`.cursor()` is the evidence; any attribute call is not."""

        paths = _target_paths(
            "def h():\n    x = con.close()\n    x.execute('y')\n"
        )
        self.assertIn(("x", "execute"), paths)
        self.assertNotIn(PYTHON_DB_CURSOR_EXECUTE_TARGET, paths)

    def test_a_rebound_name_is_not_a_cursor(self) -> None:
        paths = _target_paths(
            "def h():\n    cur = con.cursor()\n    cur = other\n    cur.execute('x')\n"
        )
        self.assertNotIn(PYTHON_DB_CURSOR_EXECUTE_TARGET, paths)


class StatementTextTests(unittest.TestCase):
    # ruff reads the *fixture strings* below as SQL built by interpolation,
    # which is exactly what they are: they are the vulnerable programs this
    # rule is supposed to report, written as data for the analyzer to read.
    # Nothing here executes a query.
    def test_an_interpolated_value_is_reported(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    sql = f\"SELECT a FROM t WHERE p = '{param}'\"\n"
                + "    cur.execute(sql)\n"
            ),
        )

    def test_a_concatenated_value_is_reported(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    sql = 'SELECT a FROM t WHERE p = ' + param\n"
                + "    cur.execute(sql)\n"
            ),
        )

    def test_a_parameterized_query_is_never_a_candidate(self) -> None:
        """Not cleared -- never reported, because no taint is in the text."""

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    sql = 'SELECT a FROM t WHERE p = ?'\n"
                + "    cur.execute(sql, (param,))\n"
            ),
        )

    def test_a_literal_statement_is_not_reported(self) -> None:
        self.assertEqual([], _findings(_HEAD + "    cur.execute('SELECT 1')\n"))

    def test_the_reviewed_policy_carries_this_rule(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    sql = 'SELECT a FROM t WHERE p = ' + param\n"
                + "    cur.execute(sql)\n",
                cli_default_project_verification_config(),
            ),
        )


if __name__ == "__main__":
    unittest.main()
