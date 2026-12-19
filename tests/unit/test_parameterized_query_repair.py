"""A CWE-89 repair rebuilds the sink call as a parameterized query, and the engine judges it.

The strategy is only proposed when the statement text at the call is provably
the f-string it rebuilds and the connection is a declared qmark-style one. Each
refusal below is a shape where that proof is missing.
"""

import hashlib
import unittest

from benchmark.repair import (
    apply_python_repair,
    python_repair_proposal,
    verify_python_repair,
)
from core_engine.parsers import LanguageId, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.contracts import Finding
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.create_default_language_registry import create_default_language_registry

_PATH = "app.py"
_STRATEGY = "AEGIS.DEV.PATCH.PYTHON.CWE-89.PARAMETERIZED-QUERY"


def _snapshot(payload: bytes) -> FileSnapshot:
    text = payload.decode("utf-8", errors="replace")
    return FileSnapshot(
        path=_PATH,
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([line for line in text.splitlines() if line.strip()]),
        sha256=hashlib.sha256(payload).hexdigest(),
    )


def _findings(payload: bytes) -> tuple[Finding, ...]:
    snapshot = _snapshot(payload)
    module = create_project_module(
        snapshot, _PATH, LanguageId.PYTHON, create_default_language_registry()
    )
    result = PythonProjectVerifier(
        cli_development_project_verification_config()
    ).analyze(((snapshot, module),))
    inner = result.verification_result
    return tuple(inner.findings) if inner else ()


def _repair(source: str) -> tuple[str, str, bytes | None]:
    payload = source.encode("utf-8")
    findings = [item for item in _findings(payload) if item.cwe_id == "CWE-89"]
    if not findings:
        return "no_finding", "no_finding", None
    proposal = python_repair_proposal(_snapshot(payload), findings[0])
    if proposal is None:
        return "no_strategy", "no_strategy", None
    patched = apply_python_repair(payload, _PATH, proposal)
    if patched is None:
        return proposal.strategy_id, "apply_failed", None
    outcome, _reported = verify_python_repair(
        patched,
        _PATH,
        findings[0].rule_id,
        frozenset(item.rule_id for item in _findings(payload)),
        cli_development_project_verification_config(),
    )
    return proposal.strategy_id, outcome, patched


def _handler(body: str, connect: str = "import sqlite3\n") -> str:
    return (
        "from flask import request\n"
        + connect
        + "\n\ndef init(app):\n"
        "    @app.route('/x', methods=['POST'])\n"
        "    def handle():\n"
        "        bar = request.form.get('q')\n"
        + body
    )


_CORPUS_BODY = (
    "        sql = f'SELECT username from USERS where password = \\'{bar}\\''\n"
    "        con = sqlite3.connect('db')\n"
    "        cur = con.cursor()\n"
    "        cur.execute(sql)\n"
    "        con.close()\n"
    "        return 'done'\n"
)


class ParameterizedQueryRepairTests(unittest.TestCase):
    def test_the_corpus_shape_is_repaired_and_the_engine_agrees(self) -> None:
        strategy, outcome, patched = _repair(_handler(_CORPUS_BODY))
        self.assertEqual(_STRATEGY, strategy)
        self.assertEqual("repaired_and_verified", outcome)
        assert patched is not None
        self.assertIn(
            b"cur.execute('SELECT username from USERS where password = ?', (bar,))",
            patched,
        )

    def test_the_declared_corpus_helper_connection_is_accepted(self) -> None:
        body = _CORPUS_BODY.replace(
            "con = sqlite3.connect('db')", "con = helpers.db_sqlite.get_connection()"
        )
        strategy, outcome, _patched = _repair(_handler(body, "import helpers.db_sqlite\n"))
        self.assertEqual(_STRATEGY, strategy)
        self.assertEqual("repaired_and_verified", outcome)

    def test_an_fstring_argument_with_two_values_is_repaired(self) -> None:
        body = (
            "        other = request.form.get('r')\n"
            "        con = sqlite3.connect('db')\n"
            "        cur = con.cursor()\n"
            "        cur.execute(f\"SELECT 1 FROM T WHERE a = '{bar}' AND b = '{other}'\")\n"
            "        con.close()\n"
            "        return 'done'\n"
        )
        strategy, outcome, patched = _repair(_handler(body))
        self.assertEqual(_STRATEGY, strategy)
        self.assertEqual("repaired_and_verified", outcome)
        assert patched is not None
        self.assertIn(b"cur.execute(\"SELECT 1 FROM T WHERE a = ? AND b = ?\", (bar, other))", patched)


class ParameterizedQueryRefusalTests(unittest.TestCase):
    def _assert_refused(self, body: str, connect: str = "import sqlite3\n") -> None:
        strategy, _outcome, _patched = _repair(_handler(body, connect))
        # The finding is still reported; only the repair is declined.
        self.assertEqual("no_strategy", strategy)

    def test_an_unquoted_interpolation_is_refused(self) -> None:
        self._assert_refused(_CORPUS_BODY.replace("\\'{bar}\\'", "{bar}"))

    def test_an_undeclared_driver_is_refused(self) -> None:
        self._assert_refused(
            _CORPUS_BODY.replace("con = sqlite3.connect('db')", "con = psycopg2.connect('db')"),
            "import psycopg2\n",
        )

    def test_a_statement_rebound_after_the_fstring_is_refused(self) -> None:
        self._assert_refused(
            _CORPUS_BODY.replace("        cur.execute(sql)\n", "        sql += ' LIMIT 1'\n        cur.execute(sql)\n")
        )

    def test_a_value_rebound_between_fstring_and_call_is_refused(self) -> None:
        self._assert_refused(
            _CORPUS_BODY.replace("        cur.execute(sql)\n", "        bar = request.form.get('z')\n        cur.execute(sql)\n")
        )

    def test_a_literal_question_mark_is_refused(self) -> None:
        self._assert_refused(_CORPUS_BODY.replace("password = ", "password LIKE \\'?\\' OR password = "))

    def test_a_call_expression_interpolation_is_refused(self) -> None:
        self._assert_refused(_CORPUS_BODY.replace("{bar}", "{bar.strip()}"))

    def test_a_statement_built_in_a_branch_is_refused(self) -> None:
        body = (
            "        if bar:\n"
            "            sql = f'SELECT 1 FROM T WHERE a = \\'{bar}\\''\n"
            "        else:\n"
            "            sql = 'SELECT 1'\n"
            "        con = sqlite3.connect('db')\n"
            "        cur = con.cursor()\n"
            "        cur.execute(sql)\n"
            "        con.close()\n"
            "        return 'done'\n"
        )
        self._assert_refused(body)


if __name__ == "__main__":
    unittest.main()
