"""A constant condition becomes a constant in the path formula.

`'should' not in TestParam` is a `comparison_operator` with two operator
tokens, so the encoder's shape check refused it as
`comparison_shape_not_supported` and the whole candidate went UNKNOWN -- even
though the condition has an answer and the answer settles which paths exist.

Encoding it as an *uninterpreted* symbol would have been the smaller change and
the wrong one: a free boolean makes every path satisfiable, so a tainted arm
the condition can never take would be reported. Folding it to a constant is
what makes the formula say something true, and it cuts both ways -- the arm the
constant selects is reported, the arm it rules out is not.

This is the encoder's half of the constant work. The grammar's half, in
`_analyze_use`, decides which *definitions* reach; this decides which *paths*
do.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.create_default_language_registry import create_default_language_registry

_SUBPROCESS = "AEGIS.PYTHON.CWE-78.SUBPROCESS-SHELL"
_EVAL_EXEC = "AEGIS.PYTHON.CWE-94.EVAL-EXEC.REQUEST"

_HEAD = (
    "from flask import request\nimport subprocess\n\n\ndef handle():\n"
    "    param = request.form.get('q')\n    t = 'This should never happen'\n"
)
_TAIL = "    subprocess.run('echo ' + bar, shell=True)\n"


def _analyze(source: str):
    payload = source.encode("utf-8")
    snapshot = FileSnapshot(
        path="app.py",
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([line for line in source.split("\n") if line.strip()]),
        sha256=hashlib.sha256(payload).hexdigest(),
    )
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    return PythonProjectVerifier(
        cli_development_project_verification_config()
    ).analyze(((snapshot, module),))


def _findings(source: str) -> list[str]:
    inner = _analyze(source).verification_result
    return [] if inner is None else sorted(f.rule_id for f in inner.findings)


def _constraint_unknown(source: str) -> bool:
    return "violation_constraint_unknown" in {
        item.reason_code for item in _analyze(source).limitations
    }


class MembershipConditionTests(unittest.TestCase):
    def test_a_constant_membership_selecting_the_tainted_else(self) -> None:
        """The BenchmarkTest00167 condition, reduced to what decides it."""

        source = (
            _HEAD
            + "    if 'should' not in t:\n        bar = 'safe'\n"
            + "    else:\n        bar = param\n"
            + _TAIL
        )
        self.assertEqual([_SUBPROCESS], _findings(source))
        self.assertFalse(_constraint_unknown(source))

    def test_a_constant_membership_selecting_the_tainted_consequence(self) -> None:
        source = (
            _HEAD
            + "    if 'should' in t:\n        bar = param\n"
            + "    else:\n        bar = 'safe'\n"
            + _TAIL
        )
        self.assertEqual([_SUBPROCESS], _findings(source))

    def test_the_code_execution_slice_gets_it_too(self) -> None:
        """One encoder, so eval/exec is decided by the same fold."""

        source = (
            "from flask import request\n\n\ndef handle():\n"
            "    param = request.form.get('q')\n"
            "    t = 'This should never happen'\n"
            "    if 'should' not in t:\n        bar = 'safe'\n"
            "    else:\n        bar = param\n    exec(bar)\n"
        )
        self.assertEqual([_EVAL_EXEC], _findings(source))

    def test_a_runtime_membership_is_still_undecided(self) -> None:
        """`'x' in param` is a real question, and stays one."""

        source = (
            _HEAD
            + "    if 'x' in param:\n        bar = param\n"
            + "    else:\n        bar = 'safe'\n"
            + _TAIL
        )
        self.assertEqual([], _findings(source))
        self.assertTrue(_constraint_unknown(source))


class NotAFreeSymbolTests(unittest.TestCase):
    def test_a_constant_ruling_the_tainted_arm_out_is_not_reported(self) -> None:
        """The reason this is a fold and not an uninterpreted symbol.

        A free boolean would make this path satisfiable and report a command
        the condition can never build.
        """

        source = (
            _HEAD
            + "    if 'should' in t:\n        bar = 'safe'\n"
            + "    else:\n        bar = param\n"
            + _TAIL
        )
        self.assertEqual([], _findings(source))


if __name__ == "__main__":
    unittest.main()
