"""Command injection from a web request, not from `input()`.

The request-source extension was built for CWE-94 and stopped there. Of the 24
upstream-vulnerable OWASP samples still missed, **13 are CWE-78**, and every one
of them failed at the very first step: the command-injection rules recognise
only `input()`, which no web application calls. Measured before this rule
existed, `request.form.get('q') -> os.system(...)` produced nothing at all --
not an inconclusive verdict, nothing.

`AEGIS.PYTHON.CWE-78.OS-SYSTEM.REQUEST` is the same construction as the CWE-94
request rule: a separate rule on a separate profile, reading the reviewed
accessor tuple, leaving the frozen rule and its profile untouched. The sink
stays `os.system` argument zero, so a miss can still be attributed to the
source side or the sink side but never to both at once.
"""

import hashlib
import unittest

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import LanguageId, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_intraprocedural_analysis_components import (
    python_intraprocedural_analysis_components,
)
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.neutralization import ShellProfile
from core_engine.verifiers.project_verification import (
    PythonProjectVerificationConfig,
)
from core_engine.verifiers.rules.languages.python.python_cwe_78_os_system_request_rule import (
    python_cwe_78_os_system_request_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_78_os_system_rule import (
    python_cwe_78_os_system_rule,
)
from core_engine.verifiers.rules.languages.python.python_request_source_targets import (
    PYTHON_REQUEST_SOURCE_TARGETS,
)
from local.cli.cli_default_project_verification_config import (
    cli_default_project_verification_config,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.create_default_language_registry import create_default_language_registry

_REQUEST = "AEGIS.PYTHON.CWE-78.OS-SYSTEM.REQUEST"

_FROM_REQUEST = (
    "from flask import request\nimport os\n\n\ndef handle():\n"
    "    param = request.form.get('q')\n    os.system('echo ' + param)\n"
)
_FROM_INPUT = "import os\n\n\ndef handle():\n    param = input()\n    os.system('echo ' + param)\n"
_LITERAL_ONLY = (
    "from flask import request\nimport os\n\n\ndef handle():\n"
    "    os.system('echo hello')\n"
)


def _findings(
    source: str, config: PythonProjectVerificationConfig
) -> list[str]:
    payload = source.encode("utf-8")
    snapshot = FileSnapshot(
        path="app.py",
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len(
            [line for line in source.split("\n") if line.strip()]
        ),
        sha256=hashlib.sha256(payload).hexdigest(),
    )
    module = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    result = PythonProjectVerifier(config).analyze(((snapshot, module),))
    inner = result.verification_result
    return [] if inner is None else [finding.rule_id for finding in inner.findings]


class RequestSourcesReachTheShellTests(unittest.TestCase):
    def test_the_reviewed_policy_still_sees_nothing(self) -> None:
        """The frozen engine is unchanged; that is the baseline being moved."""

        self.assertEqual(
            [], _findings(_FROM_REQUEST, cli_default_project_verification_config())
        )

    def test_the_development_policy_reports_it(self) -> None:
        self.assertEqual(
            [_REQUEST],
            _findings(_FROM_REQUEST, cli_development_project_verification_config()),
        )

    def test_the_input_flow_is_still_found_exactly_once(self) -> None:
        """The reviewed rule is dropped from the config, not its coverage.

        `("input",)` is in the request tuple, so the request rule is a strict
        superset of the reviewed one. Selecting both reported one vulnerability
        twice; selecting only the superset must not lose the flow.
        """

        self.assertEqual(
            [_REQUEST],
            _findings(_FROM_INPUT, cli_development_project_verification_config()),
        )

    def test_a_literal_command_is_not_reported(self) -> None:
        """Nothing tainted reaches the sink, under either policy."""

        for name, config in (
            ("reviewed", cli_default_project_verification_config()),
            ("development", cli_development_project_verification_config()),
        ):
            with self.subTest(policy=name):
                self.assertEqual([], _findings(_LITERAL_ONLY, config))


class ProfileIdentityTests(unittest.TestCase):
    def test_the_two_rules_do_not_share_a_profile(self) -> None:
        """Two source sets must never share one profile identity."""

        frozen = python_cwe_78_os_system_rule()
        request = python_cwe_78_os_system_request_rule()
        self.assertNotEqual(
            (frozen.analysis_profile_id, frozen.analysis_profile_version),
            (request.analysis_profile_id, request.analysis_profile_version),
        )
        self.assertNotEqual(
            frozen.taint_policy.source_call_targets,
            request.taint_policy.source_call_targets,
        )

    def test_it_reads_the_shared_reviewed_accessor_tuple(self) -> None:
        """One tuple, so the CWE-78 and CWE-94 rules cannot drift apart."""

        self.assertEqual(
            PYTHON_REQUEST_SOURCE_TARGETS,
            python_cwe_78_os_system_request_rule().taint_policy.source_call_targets,
        )

    def test_the_sink_side_is_unchanged(self) -> None:
        """One axis at a time: sources moved, sinks did not."""

        frozen = python_cwe_78_os_system_rule()
        request = python_cwe_78_os_system_request_rule()
        self.assertEqual(
            frozen.taint_policy.sink_call_targets,
            request.taint_policy.sink_call_targets,
        )
        self.assertEqual(
            [(sink.target_path, sink.argument_indices) for sink in frozen.sinks],
            [(sink.target_path, sink.argument_indices) for sink in request.sinks],
        )

    def test_a_rule_may_not_claim_the_profile_with_other_sources(self) -> None:
        """The profile guard is exact, the way the CWE-94 one is."""

        from dataclasses import replace

        borrowed = replace(
            python_cwe_78_os_system_request_rule(),
            taint_policy=replace(
                python_cwe_78_os_system_request_rule().taint_policy,
                source_call_targets=(("input",),),
            ),
        )
        with self.assertRaises(VerifierContractError):
            python_intraprocedural_analysis_components(
                borrowed, ShellProfile.POSIX_SH
            )


if __name__ == "__main__":
    unittest.main()
