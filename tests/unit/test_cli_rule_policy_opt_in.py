"""The development policy must be reachable, and never reached by accident.

Nine of the 33 upstream-vulnerable samples in the external corpus are detected
by the request-source rule, and none of them was reachable from `aegis scan`:
the CLI registry is digest-locked to reviewed rules and that rule is
`1.1.0-dev`. Widening the lock would ship development-grade detection under a
`REVIEWED` release state it has not earned, so the policy is offered separately
instead.

Everything here is about the boundary between the two:

- the reviewed policy is the default and is pinned, down to the bytes on the
  worker wire;
- the development policy is a deliberate act, pinned like the reviewed one, and
  a report produced under it says so;
- benchmark evidence can never come from it.
"""

import unittest

from core_engine.parsers import LanguageId
from local.cli.cli_default_project_verification_config import (
    cli_default_project_verification_config,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.cli_development_rule_policy_lock import (
    CLI_DEVELOPMENT_RULE_POLICY_CONFIG_ID,
)
from local.cli.cli_development_rule_registry import cli_development_rule_registry
from local.cli.cli_rule_policy_lock import (
    CLI_RULE_POLICY_3_0_0_CONFIG_ID,
    CLI_RULE_POLICY_CONFIG_ID,
)
from local.cli.pipeline_stage import PipelineStage
from local.cli.project_verification_config_for_rule_policy import (
    project_verification_config_for_rule_policy,
)
from local.cli.rule_policy import RulePolicy
from local.cli.rule_policy_for_config_id import rule_policy_for_config_id
from local.sandbox.constants import (
    RULE_POLICY_WORKER_PROTOCOL_VERSION,
    SCAN_WORKER_PROTOCOL_VERSION,
)
from local.sandbox.create_frontend_worker_request import (
    create_frontend_worker_request,
)

_REQUEST_RULE = ("AEGIS.PYTHON.CWE-94.EVAL-EXEC.REQUEST", "1.1.0-dev")
_COMMAND_REQUEST_RULE = ("AEGIS.PYTHON.CWE-78.OS-SYSTEM.REQUEST", "1.1.0-dev")
_SUBPROCESS_SHELL_RULE = ("AEGIS.PYTHON.CWE-78.SUBPROCESS-SHELL", "1.0.0-dev")
_SQL_RULE = ("AEGIS.PYTHON.CWE-89.CURSOR-EXECUTE", "1.0.0")
_PATH_RULE = ("AEGIS.PYTHON.CWE-22.FILE-OPEN", "1.1.0")
_RANDOM_RULE = ("AEGIS.PYTHON.CWE-330.MODULE-RANDOM-STORE", "1.0.0")
_MARKUP_RULE = ("AEGIS.PYTHON.CWE-79.RESPONSE-RETURN", "1.0.0")
_SEARCH_PATH_RULE = ("AEGIS.PYTHON.CWE-427.SYS-PATH", "1.0.0")
_CREDENTIAL_RULE = (
    "AEGIS.PYTHON.CWE-259.HARDCODED-CREDENTIAL",
    "1.0.0",
)
_RESOURCE_RULE = ("AEGIS.PYTHON.CWE-772.RESOURCE-RELEASE", "1.1.0")
_BINDING_RULE = ("AEGIS.PYTHON.CWE-457.UNINITIALIZED-READ", "1.1.0")
_SEQUENCE_RULE = ("AEGIS.PYTHON.CWE-125.SEQUENCE-INDEX", "1.0.0-dev")


def _request(**overrides: object) -> str:
    arguments: dict[str, object] = {
        "project_path": "C:/tmp/project",
        "language_id": LanguageId.PYTHON,
        "stop_after": PipelineStage.VERIFICATION,
        "command": "scan",
        "detail_limit": 0,
        "memory_limit_bytes": 1024,
        "cpu_limit_seconds": 1,
        "parse_cache_root": "C:/tmp/cache",
    }
    arguments.update(overrides)
    return create_frontend_worker_request(**arguments)  # type: ignore[arg-type]


class ReviewedPolicyTests(unittest.TestCase):
    def test_the_reviewed_config_still_matches_its_pin(self) -> None:
        self.assertEqual(
            CLI_RULE_POLICY_CONFIG_ID,
            cli_default_project_verification_config().config_id,
        )

    def test_the_default_wire_request_is_byte_identical(self) -> None:
        """A scan that names no policy must send what it always sent."""

        self.assertEqual(_request(), _request(rule_policy=RulePolicy.REVIEWED))
        self.assertNotIn("rule_policy", _request())
        self.assertIn(SCAN_WORKER_PROTOCOL_VERSION, _request())

    def test_the_reviewed_policy_excludes_the_request_rule(self) -> None:
        config = cli_default_project_verification_config()
        self.assertNotEqual(config.config_id, CLI_DEVELOPMENT_RULE_POLICY_CONFIG_ID)


class DevelopmentPolicyIsReachableTests(unittest.TestCase):
    def test_the_development_config_matches_its_own_pin(self) -> None:
        self.assertEqual(
            CLI_DEVELOPMENT_RULE_POLICY_CONFIG_ID,
            cli_development_project_verification_config().config_id,
        )

    def test_the_registry_carries_the_reviewed_rules_and_the_development_ones(
        self,
    ) -> None:
        """Fifteen: the eleven reviewed rules, plus four development ones.

        The registry keeps the reviewed CWE-78 and CWE-94 rules even though the
        development *config* no longer selects them -- the registry is the set
        of rules that exist, the config is the set that runs.
        """

        registry = cli_development_rule_registry()
        references = {
            (reference.rule_id, reference.rule_version)
            for reference in registry.manifests
        }
        self.assertEqual(15, len(references))
        for rule in (
            _REQUEST_RULE,
            _COMMAND_REQUEST_RULE,
            _SUBPROCESS_SHELL_RULE,
            _SQL_RULE,
            _PATH_RULE,
            _RANDOM_RULE,
            _MARKUP_RULE,
            _SEARCH_PATH_RULE,
            _CREDENTIAL_RULE,
            _RESOURCE_RULE,
            _BINDING_RULE,
            _SEQUENCE_RULE,
        ):
            with self.subTest(rule=rule[0]):
                self.assertIn(rule, references)

    def test_every_development_rule_is_registered_experimental(self) -> None:
        """Experimental is what forces the caller to opt in."""

        from core_engine.verifiers.rule_sdk import RuleReleaseState

        registry = cli_development_rule_registry()
        seen = {
            (reference.rule_id, reference.rule_version): manifest.release_state
            for reference, manifest in registry.manifests.items()
        }
        for rule in (
            _REQUEST_RULE,
            _COMMAND_REQUEST_RULE,
            _SUBPROCESS_SHELL_RULE,
            _SEQUENCE_RULE,
        ):
            with self.subTest(rule=rule[0]):
                self.assertIs(RuleReleaseState.EXPERIMENTAL, seen.get(rule))
        # Promoted by the 2026-09-15 and 2026-09-20 project-owner reviews.
        for rule in (
            _SEARCH_PATH_RULE,
            _CREDENTIAL_RULE,
            _BINDING_RULE,
            _SQL_RULE,
            _PATH_RULE,
            _RANDOM_RULE,
            _MARKUP_RULE,
            _RESOURCE_RULE,
        ):
            with self.subTest(rule=rule[0]):
                self.assertIs(RuleReleaseState.REVIEWED, seen.get(rule))

    def test_asking_for_development_changes_the_wire_request(self) -> None:
        request = _request(rule_policy=RulePolicy.DEVELOPMENT)
        self.assertIn('"rule_policy":"development"', request)
        self.assertIn(RULE_POLICY_WORKER_PROTOCOL_VERSION, request)

    def test_the_selector_resolves_both_policies(self) -> None:
        self.assertEqual(
            CLI_RULE_POLICY_CONFIG_ID,
            project_verification_config_for_rule_policy(
                RulePolicy.REVIEWED
            ).config_id,
        )
        self.assertEqual(
            CLI_DEVELOPMENT_RULE_POLICY_CONFIG_ID,
            project_verification_config_for_rule_policy(
                RulePolicy.DEVELOPMENT
            ).config_id,
        )


class PolicyProvenanceTests(unittest.TestCase):
    def test_a_config_digest_names_its_policy(self) -> None:
        self.assertIs(
            RulePolicy.REVIEWED, rule_policy_for_config_id(CLI_RULE_POLICY_CONFIG_ID)
        )
        self.assertIs(
            RulePolicy.DEVELOPMENT,
            rule_policy_for_config_id(CLI_DEVELOPMENT_RULE_POLICY_CONFIG_ID),
        )
        self.assertIs(
            RulePolicy.REVIEWED,
            rule_policy_for_config_id(CLI_RULE_POLICY_3_0_0_CONFIG_ID),
        )

    def test_an_unknown_digest_is_not_labelled_reviewed(self) -> None:
        """Silence beats a wrong label on a security report."""

        self.assertIsNone(rule_policy_for_config_id("0" * 64))


class BenchmarkEvidenceGuardTests(unittest.TestCase):
    def test_benchmark_evidence_refuses_a_development_policy(self) -> None:
        """Unreviewed detections must never enter the measurement path."""

        with self.assertRaises(ValueError) as raised:
            _request(benchmark_evidence=True, rule_policy=RulePolicy.DEVELOPMENT)
        self.assertIn("reviewed rule policy", str(raised.exception))

    def test_benchmark_evidence_still_works_under_the_reviewed_policy(self) -> None:
        request = _request(benchmark_evidence=True)
        self.assertIn('"benchmark_evidence":true', request)


if __name__ == "__main__":
    unittest.main()
