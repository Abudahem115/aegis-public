"""When the branch is not a choice, say so — and only then.

The command grammar refuses a name two branches disagree about. That refusal is
right whenever the condition is a real runtime question, and wrong when the
condition is `mode == "on"` with `mode = "on"` three lines above: there the
tainted arm either runs or cannot, and the answer is computable.

Two things make the answer safe rather than merely likely.

A name is folded only if the whole function binds it **once**. Every other way
Python binds a name -- augmented assignment, a `for` target, `with ... as`,
`except ... as`, a walrus, an import alias, a parameter, `global`/`nonlocal`,
tuple unpacking, a subscript store -- disqualifies it, because any of them mean
the value at the condition is not the one written at the assignment.

And a name is only read if its binding **ends before the condition begins**. A
name read before its only assignment raises `UnboundLocalError`; folding it
would answer a question about a program that does not run.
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
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_constant_expression_value import (
    UNKNOWN,
    python_constant_expression_value,
)
from core_engine.verifiers.languages.python.python_function_constant_names import (
    python_function_constant_names,
)
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.create_default_language_registry import create_default_language_registry

_RULE = "AEGIS.PYTHON.CWE-78.SUBPROCESS-SHELL"

_HEAD = (
    "from flask import request\nimport subprocess\n\n\ndef handle():\n"
    "    param = request.form.get('q')\n"
)
_TAIL = "    subprocess.run('echo ' + bar, shell=True)\n"


def _findings(source: str) -> list[str]:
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
    result = PythonProjectVerifier(
        cli_development_project_verification_config()
    ).analyze(((snapshot, module),))
    inner = result.verification_result
    return [] if inner is None else sorted(f.rule_id for f in inner.findings)


def _names(source: str) -> dict[str, object]:
    payload = source.encode("utf-8")
    tree = parse_valid_python_tree(payload, "t.py", load_python_language())
    table = python_function_constant_names(tree.root_node.named_children[0])
    return {name: value for name, (_end, value) in table.items()}


class ConstantExpressionTests(unittest.TestCase):
    def test_it_uses_python_own_operators(self) -> None:
        names = {"t": "This should never happen", "possible": "ABC", "n": 1}
        for expression, expected in (
            ("'should' in t", True),
            ("'should' not in t", False),
            ("possible[0]", "A"),
            ("possible[0] == 'A'", True),
            ("not n", False),
            ("n == 1 and 'x' not in t", True),
        ):
            with self.subTest(expression=expression):
                self.assertEqual(
                    expected, python_constant_expression_value(expression, names)
                )

    def test_anything_it_does_not_model_is_unknown(self) -> None:
        """UNKNOWN is a sentinel, not None: None is a value Python produces."""

        for expression in ("x + 1", "len(t)", "t.upper()", "possible[9]", "1 in 'abc'"):
            with self.subTest(expression=expression):
                self.assertIs(
                    UNKNOWN,
                    python_constant_expression_value(
                        expression, {"t": "abc", "possible": "ABC"}
                    ),
                )

    def test_a_none_value_is_a_value_and_not_a_refusal(self) -> None:
        self.assertIsNone(python_constant_expression_value("x", {"x": None}))


class SingleBindingTests(unittest.TestCase):
    def test_a_name_bound_once_to_a_literal_is_folded(self) -> None:
        self.assertEqual({"s": "a"}, _names("def f():\n    s = 'a'\n"))

    def test_a_name_may_be_built_from_an_earlier_one(self) -> None:
        self.assertEqual(
            {"possible": "ABC", "guess": "A"},
            _names("def f():\n    possible = 'ABC'\n    guess = possible[0]\n"),
        )

    def test_every_other_way_of_binding_disqualifies_it(self) -> None:
        for label, source in (
            ("reassigned", "def f():\n    s = 'a'\n    s = 'b'\n"),
            ("augmented", "def f():\n    s = 'a'\n    s += 'b'\n"),
            ("for_target", "def f():\n    s = 'a'\n    for s in items:\n        pass\n"),
            ("parameter", "def f(s):\n    s = 'a'\n"),
            (
                "with_alias",
                "def f():\n    s = 'a'\n    with open(p) as s:\n        pass\n",
            ),
            (
                "except_alias",
                "def f():\n    s = 'a'\n    try:\n        pass\n"
                "    except ValueError as s:\n        pass\n",
            ),
            ("global_decl", "def f():\n    global s\n    s = 'a'\n"),
            ("nonlocal_decl", "def f():\n    nonlocal s\n    s = 'a'\n"),
            ("tuple_unpack", "def f():\n    s, t = 'a', 'b'\n"),
            ("walrus", "def f():\n    s = 'a'\n    if (s := g()):\n        pass\n"),
            ("import_alias", "def f():\n    s = 'a'\n    import s\n"),
            ("subscript_store", "def f():\n    s = 'abc'\n    s[0] = 'z'\n"),
        ):
            with self.subTest(case=label):
                self.assertNotIn("s", _names(source))


class BranchSelectionTests(unittest.TestCase):
    def test_a_constant_selecting_the_tainted_arm_is_reported(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    mode = 'on'\n    if mode == 'on':\n        bar = param\n"
                + "    else:\n        bar = 'safe'\n"
                + _TAIL
            ),
        )

    def test_it_works_when_the_tainted_arm_is_the_else(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    mode = 'on'\n    if mode == 'off':\n        bar = 'safe'\n"
                + "    else:\n        bar = param\n"
                + _TAIL
            ),
        )

    def test_a_value_derived_from_a_constant_decides_it_too(self) -> None:
        """`possible[0]` is the OWASP shape, and it is one round of folding."""

        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    possible = 'ABC'\n    guess = possible[0]\n"
                + "    if guess == 'A':\n        bar = param\n"
                + "    else:\n        bar = 'safe'\n"
                + _TAIL
            ),
        )

    def test_a_runtime_condition_leaves_the_tainted_arm_live(self) -> None:
        """Undecided means both arms exist, and one of them injects."""

        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    if param:\n        bar = param\n    else:\n        bar = 'safe'\n"
                + _TAIL
            ),
        )

    def test_a_rebound_name_decides_nothing(self) -> None:
        """Contrasted against the fold: with it the arm is ruled out, without
        it the arm stays live and is reported."""

        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    mode = 'on'\n    mode = 'off'\n"
                + "    if mode == 'on':\n        bar = 'safe'\n"
                + "    else:\n        bar = param\n"
                + _TAIL
            ),
        )

    def test_a_name_read_before_its_binding_decides_nothing(self) -> None:
        """Reading it there raises; there is no branch to select.

        Same contrast as above: the fold would have ruled the tainted arm out,
        and because it does not apply the arm stays live.
        """

        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    if mode == 'on':\n        bar = 'safe'\n"
                + "    else:\n        bar = param\n    mode = 'on'\n"
                + _TAIL
            ),
        )

    def test_the_constant_may_also_rule_the_tainted_arm_out(self) -> None:
        """No finding, and the point is that it is not a false positive.

        This is the direction that made `match` support a false-positive
        machine: the tainted arm looks reachable until the condition is read.
        """

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    mode = 'on'\n    if mode == 'on':\n        bar = 'safe'\n"
                + "    else:\n        bar = param\n"
                + _TAIL
            ),
        )


if __name__ == "__main__":
    unittest.main()
