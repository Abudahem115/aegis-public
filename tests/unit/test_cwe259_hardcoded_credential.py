"""Hard-coded credentials: the only family whose source is resolved too.

Every other rule declares a source that is a call — the program asking
something outside itself for a value. A constant is the opposite: the value is
in the source text, so there is no call to name and no taint to follow unless
the literal itself becomes one. The parser resolves it to
`('<string-literal>', 'value')`.

The sink is resolved for the mirror-image reason. The parameter belongs to
whichever library the program uses, and no policy could enumerate them; what
every one of them shares is that the caller wrote `password=`. That is a name
test, and it is acceptable here for a reason worth stating: it makes a *risk*
claim rest on a name, where being wrong reports something harmless. Reading a
function named `escape_for_html` as proof of escaping would make a *safety*
claim rest on a name, where being wrong clears a real weakness.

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

_RULE = "AEGIS.PYTHON.CWE-259.HARDCODED-CREDENTIAL"

_HEAD = "import os\nimport pymysql\n\n\ndef connect_for(user):\n"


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


class HardcodedCredentialTests(unittest.TestCase):
    def test_a_literal_reaching_a_credential_keyword_is_reported(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    password = 'hunter2'\n"
                + "    return pymysql.connect(user=user, password=password)\n"
            ),
        )

    def test_an_inline_literal_is_reported(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD + "    return pymysql.connect(user=user, password='hunter2')\n"
            ),
        )

    def test_each_credential_keyword_is_a_sink(self) -> None:
        for keyword in ("token", "api_key", "secret", "passwd", "client_secret"):
            with self.subTest(keyword=keyword):
                self.assertEqual(
                    [_RULE],
                    _findings(
                        _HEAD
                        + f"    return pymysql.connect(user=user, {keyword}='x')\n"
                    ),
                )

    def test_a_runtime_value_is_never_a_candidate(self) -> None:
        """Not cleared -- there is no constant, so there is no flow."""

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    password = os.environ['DB_PASSWORD']\n"
                + "    return pymysql.connect(user=user, password=password)\n"
            ),
        )

    def test_a_literal_at_a_keyword_that_is_not_a_credential(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    host = 'db.internal'\n"
                + "    return pymysql.connect(user=user, host=host)\n"
            ),
        )

    def test_a_literal_that_never_reaches_a_credential(self) -> None:
        self.assertEqual(
            [], _findings(_HEAD + "    greeting = 'hello'\n    return greeting\n")
        )

    def test_a_placeholder_replaced_before_use_is_not_reported(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    password = 'CHANGEME'\n"
                + "    password = os.environ['DB_PASSWORD']\n"
                + "    return pymysql.connect(user=user, password=password)\n"
            ),
        )

    def test_a_container_read_in_keyword_value_position_names_its_element(
        self,
    ) -> None:
        """The same resolution an assigned or a positional read gets."""

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    settings = {}\n"
                + "    settings['label'] = 'production'\n"
                + "    settings['pw'] = os.environ['DB_PASSWORD']\n"
                + "    return pymysql.connect(user=user, password=settings['pw'])\n"
            ),
        )

    def test_the_reviewed_policy_carries_this_rule_since_3_0_0(self) -> None:
        """Promoted by the author's review of 2026-09-15."""

        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD + "    return pymysql.connect(user=user, password='hunter2')\n",
                cli_default_project_verification_config(),
            ),
        )


if __name__ == "__main__":
    unittest.main()
