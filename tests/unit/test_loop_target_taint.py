"""A loop variable carries the taint of what it iterates over.

`for name in request.args.getlist('q')` binds `name` from an element of a
tainted iterable, and an element of a tainted iterable is tainted -- the same
rule a subscript of one gets. Until now the taint layer emitted
`iteration_element_flow` for **every** loop target in a function, which made
any function containing a `for` statement partial, and nothing downstream can
conclude on a partial function. A loop anywhere in a handler was enough to
silence the whole file.

The transfer is modeled in two places, because two layers were refusing.
The taint syntax facts describe `for name in values` as a binding of `name`
from `values`, so the solver follows it; and the command grammar reads a loop
variable the way it reads a subscript, accepting the iterable only when every
fragment it yields is raw taint. Anything else is refused, because the
element's *text* would otherwise be a guess.

`request.form.keys()` and the four other `keys` accessors are sources at the
same time. A parameter name is supplied by the request as much as its value is.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.rules.languages.python.python_request_source_targets import (
    PYTHON_REQUEST_SOURCE_TARGETS,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.create_default_language_registry import create_default_language_registry

_RULE = "AEGIS.PYTHON.CWE-78.OS-SYSTEM.REQUEST"

_HEAD = "from flask import request\nimport os\n\n\ndef handle():\n"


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


class LoopTargetTaintTests(unittest.TestCase):
    def test_the_loop_variable_reaches_the_sink(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    for name in request.args.getlist('q'):\n"
                + "        os.system('echo ' + name)\n"
            ),
        )

    def test_it_survives_an_assignment_inside_the_loop(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    for name in request.args.getlist('q'):\n"
                + "        bar = name\n        os.system('echo ' + bar)\n"
            ),
        )

    def test_it_survives_being_carried_out_of_the_loop(self) -> None:
        """The OWASP shape: a `param = ''` default the loop may overwrite."""

        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    param = ''\n"
                + "    for name in request.args.getlist('q'):\n"
                + "        param = name\n        break\n"
                + "    os.system('echo ' + param)\n"
            ),
        )

    def test_a_loop_over_something_untainted_is_not_reported(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    for name in ['a', 'b']:\n"
                + "        os.system('echo ' + name)\n"
            ),
        )

    def test_a_loop_over_a_partly_tainted_string_is_refused(self) -> None:
        """One character of `'echo ' + value` is never the value.

        This is the false positive the taint check exists to stop. Without it
        the loop variable takes the whole expression's fragments -- literal and
        taint together -- and a command built from a single character is
        reported as injectable.
        """

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    for name in 'echo ' + request.args.get('q'):\n"
                + "        os.system('run ' + name)\n"
            ),
        )

    def test_a_loop_over_an_unknown_iterable_is_refused(self) -> None:
        """Not a miss to hide: the element's text would be a guess."""

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    for name in something():\n"
                + "        os.system('echo ' + name)\n"
            ),
        )


class KeysAreSourcesTests(unittest.TestCase):
    def test_every_accessor_declares_keys(self) -> None:
        for accessor in ("args", "cookies", "form", "headers", "values"):
            with self.subTest(accessor=accessor):
                self.assertIn(
                    ("request", accessor, "keys"), PYTHON_REQUEST_SOURCE_TARGETS
                )

    def test_a_parameter_name_read_from_keys_is_tainted(self) -> None:
        """`for name in request.form.keys()` is how four samples read input."""

        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    for name in request.form.keys():\n"
                + "        os.system('echo ' + name)\n"
            ),
        )


if __name__ == "__main__":
    unittest.main()
