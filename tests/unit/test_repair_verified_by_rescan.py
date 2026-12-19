"""Repair is proposed by a strategy and judged by the engine, never by itself.

Every test here ends at the same place: the repaired bytes are handed back to
the same policy that reported the weakness, and what it says is the result. A
strategy that declared its own output safe would be asserting exactly the thing
this project refuses to assert anywhere else.

Two strategies exist, and both were chosen because the engine can check them.
CWE-79 is escaped where the handler first holds the value, which the CWE-79
slice recognises as a cleared candidate. CWE-330 is replaced with the `secrets`
function that computes the same thing from the operating system's entropy,
after which there is no weak source and no candidate at all.

The placement of the escape is the part a measurement decided. Wrapping the
source call rather than the assigned value escapes *inside* a percent-decode,
so the decode undoes it -- and the engine catches that, which is the loop
working.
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
    """Report, propose, apply, and re-scan. Returns (strategy, outcome, bytes)."""

    payload = source.encode("utf-8")
    findings = _findings(payload)
    if not findings:
        return "no_finding", "no_finding", None
    finding = findings[0]
    proposal = python_repair_proposal(_snapshot(payload), finding)
    if proposal is None:
        return "no_strategy", "no_strategy", None
    patched = apply_python_repair(payload, _PATH, proposal)
    if patched is None:
        return proposal.strategy_id, "apply_failed", None
    outcome, _reported = verify_python_repair(
        patched,
        _PATH,
        finding.rule_id,
        frozenset(item.rule_id for item in findings),
        cli_development_project_verification_config(),
    )
    return proposal.strategy_id, outcome, patched


_HANDLER = (
    "from flask import request\n\n\ndef init(app):\n"
    "    @app.route('/x', methods=['POST'])\n    def handle():\n"
)


class HtmlEscapeRepairTests(unittest.TestCase):
    def test_a_reflected_value_is_repaired_and_the_engine_agrees(self) -> None:
        strategy, outcome, patched = _repair(
            _HANDLER
            + "        param = request.form.get('q')\n"
            + "        return f'v {param}'\n"
        )
        self.assertEqual("AEGIS.DEV.PATCH.PYTHON.CWE-79.ESCAPE-REQUEST-VALUE", strategy)
        self.assertEqual("repaired_and_verified", outcome)
        assert patched is not None
        self.assertIn(b"html.escape(request.form.get('q'))", patched)

    def test_the_escape_wraps_the_decode_rather_than_hiding_inside_it(self) -> None:
        """`unquote_plus(escape(x))` decodes the escaping away again.

        The engine would catch it -- the definition is assigned a decode call,
        not an escape call -- so this asserts the shape as well as the verdict.
        """

        strategy, outcome, patched = _repair(
            "import urllib.parse\n"
            + _HANDLER
            + "        param = urllib.parse.unquote_plus(request.form.get('q'))\n"
            + "        return f'v {param}'\n"
        )
        self.assertEqual("AEGIS.DEV.PATCH.PYTHON.CWE-79.ESCAPE-REQUEST-VALUE", strategy)
        self.assertEqual("repaired_and_verified", outcome)
        assert patched is not None
        self.assertIn(
            b"html.escape(urllib.parse.unquote_plus(request.form.get('q')))", patched
        )

    def test_the_import_lands_after_a_module_docstring(self) -> None:
        """Putting it first would take `__doc__` away, which is a change."""

        _strategy, outcome, patched = _repair(
            '"""A module docstring."""\n'
            + _HANDLER
            + "        param = request.form.get('q')\n"
            + "        return f'v {param}'\n"
        )
        self.assertEqual("repaired_and_verified", outcome)
        assert patched is not None
        self.assertTrue(patched.startswith(b'"""A module docstring."""\nimport html\n'))


class StrongRandomRepairTests(unittest.TestCase):
    _HEAD = (
        "import random\nfrom helpers.utils import mysession\n\n\n"
        "def handle():\n    cookie = 'rememberMe1'\n"
    )

    def test_each_exact_equivalent_is_repaired_and_verified(self) -> None:
        for call, expected in (
            ("random.random()", b"secrets.randbits(53) / (1 << 53)"),
            ("random.getrandbits(32)", b"secrets.randbits(32)"),
            ("random.randbytes(16)", b"secrets.token_bytes(16)"),
            ("random.randint(0, 9)", b"(0) + secrets.randbelow((9) - (0) + 1)"),
        ):
            with self.subTest(call=call):
                strategy, outcome, patched = _repair(
                    self._HEAD
                    + f"    value = str({call})\n"
                    + "    mysession[cookie] = value\n"
                )
                self.assertEqual(
                    "AEGIS.DEV.PATCH.PYTHON.CWE-330.STRONG-GENERATOR", strategy
                )
                self.assertEqual("repaired_and_verified", outcome)
                assert patched is not None
                self.assertIn(expected, patched)

    def test_a_generator_with_no_equivalent_is_refused(self) -> None:
        """A normal deviate has no `secrets` counterpart, and inventing one
        would change what the program computes rather than where its
        randomness comes from."""

        strategy, outcome, _patched = _repair(
            self._HEAD
            + "    value = str(random.normalvariate())\n"
            + "    mysession[cookie] = value\n"
        )
        self.assertEqual("no_strategy", strategy)
        self.assertEqual("no_strategy", outcome)

    def test_a_bound_that_is_a_call_is_refused(self) -> None:
        """The replacement mentions each bound twice; a call would run twice."""

        strategy, _outcome, _patched = _repair(
            self._HEAD
            + "    value = str(random.randint(0, len(cookie)))\n"
            + "    mysession[cookie] = value\n"
        )
        self.assertEqual("no_strategy", strategy)


class UnrepairedFamilyTests(unittest.TestCase):
    def test_path_traversal_has_no_expression_level_repair(self) -> None:
        """Containment under a base directory is a restructuring, not a wrap."""

        strategy, outcome, _patched = _repair(
            "from flask import request\n\n\ndef handle():\n"
            "    param = request.form.get('q')\n"
            "    return open('files/' + param, 'rb')\n"
        )
        self.assertEqual("no_strategy", strategy)
        self.assertEqual("no_strategy", outcome)


if __name__ == "__main__":
    unittest.main()
