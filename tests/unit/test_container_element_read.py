"""Reading one element back out of a container the code just filled.

`bar = map29039['keyB-29039']` and `param = headers[0]` are how the OWASP
handlers move a value one step before running it, and both stopped the command
grammar dead: a subscript was not an expression it knew, so the candidate went
`command_expression_syntax_not_supported`.

Two shapes are read, and both are the container's own writes rather than a
guess about its contents:

- a container built up locally resolves to the values written into it,
  narrowed to the matching key when the read key and every write key are
  literals, and to all of them when they are not
- a container that came from a tainted expression resolves to that taint,
  because an element of a container built from a source is no less
  attacker-controlled than the whole

The key match is what keeps this from reporting everything. `m['a'] = 'safe'`
next to `m['b'] = param` is the shape of a safe sample as much as a vulnerable
one, and reading `m['a']` must not be a finding.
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


class LocallyBuiltContainerTests(unittest.TestCase):
    def test_the_key_that_was_written_with_the_value_is_reported(self) -> None:
        """The BenchmarkTest00166 shape."""

        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    m = {}\n    m['a'] = 'safe'\n    m['b'] = param\n"
                + "    bar = m['b']\n"
                + _TAIL
            ),
        )

    def test_a_different_key_is_not(self) -> None:
        """The whole reason the write keys are compared at all."""

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    m = {}\n    m['a'] = 'safe'\n    m['b'] = param\n"
                + "    bar = m['a']\n"
                + _TAIL
            ),
        )

    def test_append_then_index_is_reported(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    lst = []\n    lst.append('safe')\n    lst.append(param)\n"
                + "    bar = lst[1]\n"
                + _TAIL
            ),
        )

    def test_an_index_it_cannot_compare_sees_every_write(self) -> None:
        """A name as the key: the read may observe any of them."""

        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    m = {}\n    m['a'] = 'safe'\n    m['b'] = param\n"
                + "    k = 'b'\n    bar = m[k]\n"
                + _TAIL
            ),
        )

    def test_a_container_with_no_tainted_write_is_not_reported(self) -> None:
        self.assertEqual(
            [],
            _findings(
                "import subprocess\n\n\ndef handle():\n"
                "    m = {}\n    m['a'] = 'safe'\n    bar = m['a']\n" + _TAIL
            ),
        )


class ContainerFromAnExpressionTests(unittest.TestCase):
    def test_an_element_of_a_tainted_container_is_tainted(self) -> None:
        """The BenchmarkTest00606 shape: `headers = ...getlist(); headers[0]`."""

        self.assertEqual(
            [_RULE],
            _findings(
                "from flask import request\nimport subprocess\n\n\ndef handle():\n"
                "    headers = request.headers.getlist('h')\n    bar = headers[0]\n"
                + _TAIL
            ),
        )

    def test_one_character_of_a_partly_tainted_string_is_refused(self) -> None:
        """`m = 'x' + param` makes `m[0]` the literal `'x'`, never the value.

        This is the false positive the taint check exists to stop. Without it
        the element takes the whole expression's fragments -- literal *and*
        taint -- and a command built from a single character that can only ever
        be `x` is reported as injectable.
        """

        self.assertEqual(
            [],
            _findings(
                _HEAD + "    m = 'x' + param\n    bar = m[0]\n" + _TAIL
            ),
        )

    def test_indexing_a_plain_string_is_refused(self) -> None:
        """`m = 'abc'; m[0]` is `'a'`, and this does not compute that."""

        self.assertEqual(
            [],
            _findings(
                "import subprocess\n\n\ndef handle():\n"
                "    m = 'abc'\n    bar = m[0]\n" + _TAIL
            ),
        )

    def test_a_container_rebound_to_something_unknown_is_refused(self) -> None:
        """`m = other` says nothing about what an element holds."""

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    m = {}\n    m['b'] = param\n    m = other\n    bar = m['b']\n"
                + _TAIL
            ),
        )


if __name__ == "__main__":
    unittest.main()
