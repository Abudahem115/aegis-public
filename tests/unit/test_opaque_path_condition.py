"""A runtime condition the engine does not model is free, not unencodable.

`if platform.system() == "Windows":` was `comparison_operands_not_supported`.
The encoder handles `==`/`!=` between an *identifier* and a literal, because a
`BOOLEAN_SYMBOL`'s identity is the set of definitions reaching the condition --
which is what lets the solver reason about two reads of the same value
agreeing. A call has no definitions, so it could not be a symbol, and refusing
it made every path through the branch unencodable. That is not caution; it is
silence about a program the engine can otherwise read completely.

`OPAQUE_CONDITION` is a separate kind rather than a loosening of
`BOOLEAN_SYMBOL`, because the two mean different things. An opaque condition
carries no definition evidence and claims none: it is keyed by its CFG node
alone, so two occurrences of the same call are two symbols. Equating them would
assert the call is pure, which nothing here has established.

What keeps this from being a licence to report anything: a comparison against a
*name* still gets its definition-backed symbol, a condition that folds to a
constant is still folded first, and everything the encoder does not recognise
is still refused.
"""

import hashlib
import unittest
from types import SimpleNamespace
from typing import cast

from core_engine.parsers import LanguageId, create_project_module
from core_engine.parsers.languages.python.load_python_language import (
    load_python_language,
)
from core_engine.parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from core_engine.validation import FileSnapshot
from core_engine.verifiers.constraints import PathPredicateKind
from core_engine.verifiers.data_flow import FunctionDataFlow
from core_engine.verifiers.languages.python.python_path_predicate_fact import (
    PythonPathPredicateFact,
)
from core_engine.verifiers.languages.python.python_path_predicate_for_condition import (
    python_path_predicate_for_condition,
)
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.create_default_language_registry import create_default_language_registry

_RULE = "AEGIS.PYTHON.CWE-78.SUBPROCESS-SHELL"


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


def _predicate(
    condition_source: str,
    flow_names: frozenset[str] = frozenset(),
) -> PythonPathPredicateFact:
    source = f"def f():\n    if {condition_source}:\n        pass\n".encode()
    tree = parse_valid_python_tree(source, "t.py", load_python_language())
    statement = tree.root_node.named_children[0].child_by_field_name("body")
    assert statement is not None
    condition = statement.named_children[0].child_by_field_name("condition")
    assert condition is not None

    # An empty flow: these conditions must be decided without one, and a
    # predicate that quietly needed definitions would fail here rather than
    # pass on evidence it had not earned.
    empty_flow = cast(
        FunctionDataFlow,
        SimpleNamespace(uses=(), reaching_definitions=(), definitions=()),
    )
    return python_path_predicate_for_condition(
        condition, "cfg:node:1", source, empty_flow, {}, flow_names
    )


class OpaqueEncodingTests(unittest.TestCase):
    def test_a_call_against_a_literal_becomes_an_opaque_condition(self) -> None:
        fact = _predicate('platform.system() == "Windows"')
        self.assertIsNone(fact.unsupported_reason)
        assert fact.predicate is not None
        self.assertIs(PathPredicateKind.OPAQUE_CONDITION, fact.predicate.kind)
        self.assertEqual((), fact.predicate.definition_ids)
        self.assertIsNone(fact.predicate.constant_value)

    def test_an_attribute_against_a_literal_too(self) -> None:
        fact = _predicate('os.name == "nt"')
        assert fact.predicate is not None
        self.assertIs(PathPredicateKind.OPAQUE_CONDITION, fact.predicate.kind)

    def test_it_is_keyed_by_the_cfg_node_and_carries_no_evidence(self) -> None:
        """Two occurrences must not be equated: that would claim purity."""

        fact = _predicate('platform.system() == "Windows"')
        assert fact.predicate is not None
        self.assertIn("cfg:node:1", fact.predicate.predicate_id)

    def test_operands_it_does_not_recognise_become_opaque(self) -> None:
        """Not refused any more, and the reason is what changed underneath.

        Refusal was never about the shape of the operands. It is about whether
        the condition constrains a value this candidate carries to the sink,
        and a caller that names no such value is saying it does not.
        """

        for condition in ("f(x) == g(y)", 'a[0] == "x"', "len(flag)"):
            with self.subTest(condition=condition):
                fact = _predicate(condition)
                self.assertIsNone(fact.unsupported_reason)
                assert fact.predicate is not None
                self.assertIs(
                    PathPredicateKind.OPAQUE_CONDITION, fact.predicate.kind
                )

    def test_a_condition_on_a_carried_value_is_refused(self) -> None:
        """The line that keeps the opaque encoding safe.

        `if '../' in bar: return` is a guard on the value that reaches the
        sink. A free boolean would assert the rejected arm is reachable, which
        is the one thing the guard exists to make untrue.
        """

        for condition in ("'../' in bar", "f(bar) == g(y)", "len(bar)"):
            with self.subTest(condition=condition):
                self.assertEqual(
                    "condition_constrains_the_candidate_value",
                    _predicate(condition, frozenset({"bar"})).unsupported_reason,
                )


class EndToEndTests(unittest.TestCase):
    def test_the_platform_branch_no_longer_blocks_a_finding(self) -> None:
        """The BenchmarkTest00167 shape, and the first CWE-78 conversion."""

        source = (
            "from flask import request\nimport platform\nimport subprocess\n\n\n"
            "def handle():\n"
            "    param = request.form.get('q')\n"
            "    if not param:\n        param = ''\n"
            "    argStr = ''\n"
            "    if platform.system() == 'Windows':\n"
            "        argStr = 'cmd.exe /c '\n"
            "    else:\n        argStr = 'sh -c '\n"
            "    argStr += f'echo {param}'\n"
            "    subprocess.run(argStr, shell=True)\n"
        )
        self.assertEqual([_RULE], _findings(source))

    def test_a_literal_command_under_the_same_branch_is_not_reported(self) -> None:
        """The branch being free must not report a command with no taint."""

        source = (
            "import platform\nimport subprocess\n\n\ndef handle():\n"
            "    argStr = ''\n"
            "    if platform.system() == 'Windows':\n"
            "        argStr = 'cmd.exe /c '\n"
            "    else:\n        argStr = 'sh -c '\n"
            "    argStr += 'echo hello'\n"
            "    subprocess.run(argStr, shell=True)\n"
        )
        self.assertEqual([], _findings(source))


if __name__ == "__main__":
    unittest.main()
