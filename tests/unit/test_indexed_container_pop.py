"""`pop` moves the value an index names, and the taint model now knows it.

The container model everywhere else is a blob: a name is credited with every
value written into it and never loses one. That is the safe direction for a
store and the wrong one after a removal, because `pop` shifts every later
element down:

    lst.append('safe')
    lst.append(param)
    lst.append('moresafe')
    lst.pop(0)
    bar = lst[1]        # 'moresafe', not param

`BenchmarkTest00424` is exactly that, upstream-labelled **safe**, and reading
it as a blob reported a literal as attacker-controlled -- the first false
positive this engine has produced on the external corpus. Its sibling
`BenchmarkTest00165` is the same shape reading `lst[0]`, which *is* the value,
and refusing both to avoid the first would have cost the second.

A list is reconstructed only when the whole picture is visible and fixed:
assigned once to `[]`, touched only by `append`, `pop` and integer-indexed
reads, every one of those statements a direct child of the same block, and
every read index in range. Anything else keeps the blob model, which stays
sound for a container nothing removes from and which the argument-vector
reader depends on.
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
from core_engine.parsers.languages.python.python_indexed_container_elements import (
    python_indexed_container_elements,
)
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.create_default_language_registry import create_default_language_registry

_EVAL_EXEC = "AEGIS.PYTHON.CWE-94.EVAL-EXEC.REQUEST"

_HEAD = (
    "from flask import request\n\n\ndef handle():\n"
    "    param = request.form.get('q')\n"
)
_FILL = (
    "    lst = []\n    lst.append('safe')\n    lst.append(param)\n"
    "    lst.append('moresafe')\n    lst.pop(0)\n"
)


def _elements(source: str) -> dict[str, list[str]]:
    payload = source.encode("utf-8")
    tree = parse_valid_python_tree(payload, "t.py", load_python_language())
    resolved = python_indexed_container_elements(tree.root_node.named_children[0])
    return {
        name: [payload[node.start_byte : node.end_byte].decode("utf-8") for node in nodes]
        for name, nodes in resolved.items()
    }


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


class ReconstructionTests(unittest.TestCase):
    def test_a_pop_removes_the_element_it_names(self) -> None:
        self.assertEqual(
            {"lst": ["param", "'moresafe'"]},
            _elements(
                "def h(param):\n    lst = []\n    lst.append('safe')\n"
                "    lst.append(param)\n    lst.append('moresafe')\n"
                "    lst.pop(0)\n    bar = lst[1]\n"
            ),
        )

    def test_one_block_is_required(self) -> None:
        """An append under an `if` does not run, so the order is not fixed."""

        self.assertEqual(
            {},
            _elements(
                "def h(param):\n    lst = []\n    lst.append('a')\n"
                "    if param:\n        lst.append(param)\n    bar = lst[0]\n"
            ),
        )

    def test_a_vector_used_anywhere_else_is_refused(self) -> None:
        """`run(lst)` may put something in it that was never appended."""

        self.assertEqual(
            {},
            _elements(
                "def h(param):\n    lst = []\n    lst.append(param)\n"
                "    run(lst)\n    bar = lst[0]\n"
            ),
        )

    def test_an_index_it_cannot_evaluate_is_refused(self) -> None:
        for label, source in (
            (
                "variable",
                "def h(param, i):\n    lst = []\n    lst.append(param)\n"
                "    bar = lst[i]\n",
            ),
            (
                "out_of_range",
                "def h(param):\n    lst = []\n    lst.append(param)\n"
                "    bar = lst[5]\n",
            ),
        ):
            with self.subTest(case=label):
                self.assertEqual({}, _elements(source))


class EndToEndTests(unittest.TestCase):
    def test_the_index_a_pop_moved_away_from_is_not_reported(self) -> None:
        """BenchmarkTest00424, and the false positive this exists to stop."""

        self.assertEqual(
            [], _findings(_HEAD + _FILL + "    bar = lst[1]\n    exec(bar)\n")
        )

    def test_the_index_the_value_moved_into_is_reported(self) -> None:
        """BenchmarkTest00165's shape: refusing both would cost this one."""

        self.assertEqual(
            [_EVAL_EXEC],
            _findings(_HEAD + _FILL + "    bar = lst[0]\n    exec(bar)\n"),
        )

    def test_a_container_it_cannot_reconstruct_keeps_the_blob_model(self) -> None:
        """Fail-closed the other way: an unreconstructable list still taints."""

        self.assertEqual(
            [_EVAL_EXEC],
            _findings(
                _HEAD
                + "    lst = []\n    lst.append('safe')\n"
                + "    if param:\n        lst.append(param)\n"
                + "    bar = lst[0]\n    exec(bar)\n"
            ),
        )


if __name__ == "__main__":
    unittest.main()
