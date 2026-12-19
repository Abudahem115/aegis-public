"""XSS: the sink is a `return`, and the slice can clear a candidate.

The value a route handler returns is not a call and not a store, so the parser
resolves it to `('<http-response>', 'return')` with the returned expression as
argument zero -- the third and last resolution of that kind the top-ten
families needed. A `return` from an ordinary function is not this: that value
goes to a caller, and the engine already follows it there.

This is also the second family whose neutralization slice can reach
EFFECTIVE_FOR_CONTEXT, because escaping is a real operation with a real name.
The claim is narrow twice over. It is element text only, and it is three named
library functions -- a project's own helper is not recognised, because a name
is not a proof.

The refusal that matters as much as the clearing is `make_response`. The OWASP
samples that hand a value to one put it in a *header*, which is not a markup
context at all, and this engine cannot say where in a response a helper puts
its argument. So it says that, rather than reporting a body it never saw.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, create_project_module
from core_engine.parsers.languages.python.python_http_response_return_target import (
    PYTHON_HTTP_RESPONSE_RETURN_TARGET,
)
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

_RULE = "AEGIS.PYTHON.CWE-79.RESPONSE-RETURN"

_HEAD = (
    "import html\nimport markupsafe\n"
    "from flask import make_response, request\n\n\n"
    "def init(app):\n"
    "    @app.route('/x', methods=['POST'])\n"
    "    def handle():\n"
    "        param = request.form.get('q')\n"
)


def _snapshot(source: str) -> FileSnapshot:
    payload = source.encode("utf-8")
    return FileSnapshot(
        path="app.py",
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([line for line in source.split("\n") if line.strip()]),
        sha256=hashlib.sha256(payload).hexdigest(),
    )


def _findings(
    source: str,
    config: PythonProjectVerificationConfig | None = None,
) -> list[str]:
    snapshot = _snapshot(source)
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    result = PythonProjectVerifier(
        config or cli_development_project_verification_config()
    ).analyze(((snapshot, module),))
    inner = result.verification_result
    return [] if inner is None else sorted(f.rule_id for f in inner.findings)


def _target_paths(source: str) -> list[tuple[str, ...] | None]:
    snapshot = _snapshot(source)
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    return [call.target_path for call in module.parsed_module.calls]


class ResponseReturnSinkTests(unittest.TestCase):
    def test_a_reflected_request_value_is_reported(self) -> None:
        self.assertEqual([_RULE], _findings(_HEAD + "        return f'v {param}'\n"))

    def test_a_value_composed_through_a_local_is_reported(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "        body = ''\n"
                + "        body += f'v {param}'\n"
                + "        return body\n"
            ),
        )

    def test_a_literal_response_is_not_reported(self) -> None:
        self.assertEqual([], _findings(_HEAD + "        return 'v fixed'\n"))

    def test_the_parser_resolves_a_handler_return(self) -> None:
        self.assertIn(
            PYTHON_HTTP_RESPONSE_RETURN_TARGET,
            _target_paths(
                "def init(app):\n"
                "    @app.route('/x')\n    def h():\n        return 'ok'\n"
            ),
        )

    def test_an_ordinary_function_return_is_not_a_sink(self) -> None:
        """That value goes to a caller, which the engine already follows."""

        paths = _target_paths("def h():\n    return 'ok'\n")
        self.assertNotIn(PYTHON_HTTP_RESPONSE_RETURN_TARGET, paths)

    def test_an_undecorated_function_beside_a_handler_is_not_a_sink(self) -> None:
        source = (
            "from flask import request\n\n\ndef init(app):\n"
            "    @app.route('/x')\n    def h():\n        return 'ok'\n"
            "    def helper():\n"
            "        return request.form.get('q')\n"
        )
        self.assertEqual([], _findings(source))

    def test_a_decorator_that_is_not_routing_makes_no_sink(self) -> None:
        """`@functools.cache` decorates a function; it does not publish one."""

        paths = _target_paths(
            "import functools\n\n\ndef outer():\n"
            "    @functools.cache\n    def h():\n        return 'ok'\n"
        )
        self.assertNotIn(PYTHON_HTTP_RESPONSE_RETURN_TARGET, paths)

    def test_a_return_inside_a_nested_function_is_not_the_handler_s(self) -> None:
        """That return belongs to the inner scope and never reaches a browser."""

        paths = _target_paths(
            "def init(app):\n"
            "    @app.route('/x')\n    def h():\n"
            "        def inner():\n            return 'inner'\n"
            "        return 'ok'\n"
        )
        self.assertEqual(
            1, sum(1 for p in paths if p == PYTHON_HTTP_RESPONSE_RETURN_TARGET)
        )

    def test_the_reviewed_policy_carries_this_rule(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD + "        return f'v {param}'\n",
                cli_default_project_verification_config(),
            ),
        )


class ElementTextEscapingTests(unittest.TestCase):
    def test_html_escape_clears_the_candidate(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "        bar = html.escape(param)\n"
                + "        return f'v {bar}'\n"
            ),
        )

    def test_markupsafe_escape_clears_it_too(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "        bar = markupsafe.escape(param)\n"
                + "        return f'v {bar}'\n"
            ),
        )

    def test_an_escape_composed_with_the_raw_value_does_not(self) -> None:
        """`escape(param) + param` is not an escape call. It is a sum."""

        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "        bar = html.escape(param) + param\n"
                + "        return f'v {bar}'\n"
            ),
        )

    def test_a_project_helper_is_not_a_recognised_escape(self) -> None:
        """A name is not a proof, and reading the body is another analysis."""

        self.assertEqual(
            [_RULE],
            _findings(
                "import helpers.utils\n"
                + _HEAD
                + "        bar = helpers.utils.escape_for_html(param)\n"
                + "        return f'v {bar}'\n"
            ),
        )


class ResponseHelperPlacementTests(unittest.TestCase):
    def test_a_value_handed_to_make_response_is_refused(self) -> None:
        """Not cleared and not reported: the placement is unknown.

        The OWASP samples that do this put the value in a header, which is not
        a markup context. The engine cannot say where a helper puts its
        argument, so it declines to say the body contains it.
        """

        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "        body = 'a custom header'\n"
                + "        body = make_response((body, {'H': param}))\n"
                + "        return body\n"
            ),
        )


if __name__ == "__main__":
    unittest.main()
