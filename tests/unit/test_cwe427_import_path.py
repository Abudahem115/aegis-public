"""Uncontrolled search path: one line, and the import system runs what it finds.

`sys.path.append(param)` makes every later import search a directory the
attacker names, so the next `import config` may run their file. The sink is an
ordinary call — unlike three of the six families before it — and what is
particular here is the argument. `append` and `extend` take the directory
first; `insert` takes the position first, so a tainted *position* is not a
search-path entry and must not be reported.

There is no neutralizer to model. Quoting a directory name does not stop the
import system searching it, and what makes an entry safe is that the program
chose it — a question about provenance the taint analysis already answers.

OWASP BenchmarkPython has no category for this weakness, so the evaluation
cases beside these tests are author-constructed and say so.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, create_project_module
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

_RULE = "AEGIS.PYTHON.CWE-427.SYS-PATH"

_HEAD = (
    "import os\nimport sys\nfrom flask import request\n\n\ndef handle():\n"
    "    param = request.form.get('name')\n"
)


def _findings(
    source: str,
    config: PythonProjectVerificationConfig | None = None,
) -> list[str]:
    payload = source.encode("utf-8")
    snapshot = FileSnapshot(
        path="app.py",
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([line for line in source.splitlines() if line.strip()]),
        sha256=hashlib.sha256(payload).hexdigest(),
    )
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    result = PythonProjectVerifier(
        config or cli_development_project_verification_config()
    ).analyze(((snapshot, module),))
    inner = result.verification_result
    return [] if inner is None else sorted(f.rule_id for f in inner.findings)


class SearchPathSinkTests(unittest.TestCase):
    def test_each_mutation_that_adds_an_entry_is_a_sink(self) -> None:
        for statement in (
            "sys.path.append(param)",
            "sys.path.extend([param])",
            "sys.path.insert(0, param)",
        ):
            with self.subTest(statement=statement):
                self.assertEqual([_RULE], _findings(_HEAD + f"    {statement}\n"))

    def test_a_tainted_insert_position_is_not_an_entry(self) -> None:
        """`insert` takes the position first. That argument is not a path."""

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    position = len(param)\n"
                + "    sys.path.insert(position, '/opt/app/plugins')\n"
            ),
        )

    def test_a_constant_directory_is_not_reported(self) -> None:
        self.assertEqual([], _findings(_HEAD + "    sys.path.append('/opt/app')\n"))

    def test_a_directory_the_program_chose_is_not_reported(self) -> None:
        """What makes an entry safe is where the value came from."""

        self.assertEqual(
            [],
            _findings(_HEAD + "    sys.path.append(os.path.dirname(__file__))\n"),
        )

    def test_a_local_list_called_path_is_not_the_search_path(self) -> None:
        self.assertEqual(
            [], _findings(_HEAD + "    path = []\n    path.append(param)\n")
        )

    def test_the_reviewed_policy_carries_this_rule_since_3_0_0(self) -> None:
        """Promoted by the author's review of 2026-09-15."""

        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD + "    sys.path.append(param)\n",
                cli_default_project_verification_config(),
            ),
        )


class ContainerReadInArgumentPositionTests(unittest.TestCase):
    """A container read names an element wherever it is written.

    Resolving it only on the right-hand side of an assignment was a gap an
    adversarial case found: `f(store['fixed'])` read the whole container and
    inherited every value ever written into it.
    """

    def test_a_literal_key_read_as_an_argument_names_its_own_value(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    parts = {}\n"
                + "    parts['tainted'] = param\n"
                + "    parts['fixed'] = '/opt/app'\n"
                + "    sys.path.append(parts['fixed'])\n"
            ),
        )

    def test_the_tainted_key_read_as_an_argument_is_still_reported(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    parts = {}\n"
                + "    parts['tainted'] = param\n"
                + "    parts['fixed'] = '/opt/app'\n"
                + "    sys.path.append(parts['tainted'])\n"
            ),
        )

    def test_an_indexed_list_read_as_an_argument_too(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    entries = []\n"
                + "    entries.append(param)\n"
                + "    entries.append('/opt/app')\n"
                + "    sys.path.append(entries[1])\n"
            ),
        )


if __name__ == "__main__":
    unittest.main()
