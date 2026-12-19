"""Missing resource release: the only family whose question is about time.

Nothing here is tainted and nothing came from an attacker. `f = open(path)` is
correct at the moment it runs and becomes a defect only if the function ends
without releasing it, so the flow this rule declares is short on purpose --
the acquiring call into the name that holds it -- and the question that decides
the finding is the neutralization slice's.

That slice can clear a candidate, which makes it the third that can, and for
the same reason as the other two: releasing a resource is a real operation with
a real name. A shell has `shlex.quote`, a document has `html.escape`, a handle
has `close`.

A `with` statement never becomes a candidate at all. It is not an assignment,
so the parser records no binding -- the construct whose whole purpose is
releasing the resource is handled by not asking the question about it.

OWASP BenchmarkPython has no category for this weakness, so the evaluation
cases beside these tests are author-constructed and say so.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, create_project_module
from core_engine.parsers.languages.python.python_resource_binding_target import (
    PYTHON_RESOURCE_BINDING_TARGET,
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

_RULE = "AEGIS.PYTHON.CWE-772.RESOURCE-RELEASE"

_HEAD = "import socket\nimport sqlite3\n\n\ndef handle(path):\n"


def _snapshot(source: str) -> FileSnapshot:
    payload = source.encode("utf-8")
    return FileSnapshot(
        path="app.py",
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([line for line in source.splitlines() if line.strip()]),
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


class ResourceBindingTests(unittest.TestCase):
    def test_an_unreleased_handle_is_reported(self) -> None:
        self.assertEqual(
            [_RULE], _findings(_HEAD + "    f = open(path)\n    return f.read()\n")
        )

    def test_each_declared_constructor_is_a_source(self) -> None:
        for acquisition in (
            "open(path)",
            "socket.socket()",
            "sqlite3.connect(path)",
        ):
            with self.subTest(acquisition=acquisition):
                self.assertEqual(
                    [_RULE],
                    _findings(_HEAD + f"    r = {acquisition}\n    return r.fileno()\n"),
                )

    def test_a_returned_resource_is_out_of_scope(self) -> None:
        """A return leaves later lifetime unmodeled; it proves no transfer."""

        for returned in ("return r", "return r, path", "return (r)"):
            with self.subTest(returned=returned):
                self.assertEqual(
                    [], _findings(_HEAD + f"    r = socket.socket()\n    {returned}\n")
                )

    def test_a_constructor_passed_directly_has_no_modeled_binding(self) -> None:
        source = _HEAD + "    register(open(path))\n    return 1\n"
        self.assertNotIn(PYTHON_RESOURCE_BINDING_TARGET, _target_paths(source))
        self.assertEqual([], _findings(source))

    def test_passing_a_bound_resource_does_not_prove_transfer_or_release(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    r = socket.socket()\n"
                + "    register(r)\n"
                + "    return r.fileno()\n"
            ),
        )

    def test_a_call_that_holds_no_resource_is_not_a_binding(self) -> None:
        paths = _target_paths(_HEAD + "    f = len(path)\n    return f\n")
        self.assertNotIn(PYTHON_RESOURCE_BINDING_TARGET, paths)

    def test_a_resource_stored_into_a_container_is_not_a_candidate(self) -> None:
        """`handles[k] = open(p)` holds the resource where no `close` on a
        name could be found for it, so the question is not asked at all."""

        source = (
            _HEAD
            + "    handles = {}\n"
            + "    handles['k'] = open(path)\n"
            + "    return handles\n"
        )
        self.assertNotIn(PYTHON_RESOURCE_BINDING_TARGET, _target_paths(source))
        self.assertEqual([], _findings(source))

    def test_a_context_manager_is_never_a_candidate(self) -> None:
        """Not cleared -- never asked. A `with` is not an assignment."""

        paths = _target_paths(
            _HEAD + "    with open(path) as g:\n        return g.read()\n"
        )
        self.assertNotIn(PYTHON_RESOURCE_BINDING_TARGET, paths)
        self.assertEqual(
            [],
            _findings(_HEAD + "    with open(path) as g:\n        return g.read()\n"),
        )

    def test_the_reviewed_policy_carries_this_rule(self) -> None:
        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD + "    f = open(path)\n    return f.read()\n",
                cli_default_project_verification_config(),
            ),
        )


class ReleaseRecognitionTests(unittest.TestCase):
    def test_a_close_in_the_same_function_clears_the_candidate(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    f = open(path)\n"
                + "    data = f.read()\n"
                + "    f.close()\n"
                + "    return data\n"
            ),
        )

    def test_a_close_in_a_finally_clause_clears_it_too(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    s = socket.socket()\n"
                + "    try:\n        return 1\n"
                + "    finally:\n        s.close()\n"
            ),
        )

    def test_closing_one_handle_does_not_clear_another(self) -> None:
        """The release has to be on the name that holds this resource."""

        self.assertEqual(
            [_RULE],
            _findings(
                _HEAD
                + "    f = open(path)\n"
                + "    other = open(path)\n"
                + "    f.close()\n"
                + "    return other.read()\n"
            ),
        )

    def test_a_close_in_another_function_does_not_clear_it(self) -> None:
        """Same name, different function. Release is a claim about this one.

        `other` closes something called `f` and says nothing about the `f`
        bound here; whether the caller ever reaches it is exactly the
        interprocedural question this profile does not answer.
        """

        self.assertEqual(
            [_RULE],
            _findings(
                "def other(f):\n    f.close()\n\n\n"
                + _HEAD
                + "    f = open(path)\n"
                + "    return f.read()\n"
            ),
        )

    def test_two_handles_both_released_report_nothing(self) -> None:
        self.assertEqual(
            [],
            _findings(
                _HEAD
                + "    f = open(path)\n"
                + "    g = open(path)\n"
                + "    data = f.read() + g.read()\n"
                + "    f.close()\n"
                + "    g.close()\n"
                + "    return data\n"
            ),
        )


if __name__ == "__main__":
    unittest.main()
