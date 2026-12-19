"""Repair must reach every rule the engine ships, or say why it does not.

Detection and repair are gated separately. The containment codemod accepts a
closed set of `(rule_id, rule_version, cwe_id)`, and a finding from a rule
outside it produces **no proposal at all** — silently, because returning None is
how the codemod declines. That is the right default and a bad failure mode: a
new rule can detect real vulnerabilities that nothing can then act on, and
nothing reports the gap.

That is exactly what happened. The request-source rule detected nine samples in
the external corpus and every one of them was unrepairable, because the rule
identity was not in the set.

These tests close the loop in both directions:

- every rule the engine ships is either supported by the patcher or listed here
  as a deliberate exception, so adding a rule (or bumping one's version) fails
  loudly instead of quietly disabling repair;
- the containment codemod actually produces a proposal for a request-source
  finding, not merely that the identity appears in a set.
"""

import hashlib
import unittest

from core_engine.parsers import LanguageId, ProjectModule, create_project_module
from core_engine.patchers.languages.python.python_block_unsafe_sink import (
    SUPPORTED_RULES,
)
from core_engine.patchers.languages.python.python_patcher_plugin import (
    PythonPatcherPlugin,
)
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.neutralization import ShellProfile
from core_engine.verifiers.process_execution import ProcessPlatformProfile
from core_engine.verifiers.rule_sdk import (
    RulePipelineKind,
    RuleReference,
    RuleReleaseState,
    build_python_project_verification_config_from_rule_registry,
    create_rule_manifest,
    create_rule_registry,
)
from core_engine.verifiers.rules import TaintRuleDefinition
from core_engine.verifiers.rules.languages.python.python_cwe_78_os_system_rule import (
    python_cwe_78_os_system_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_94_eval_exec_request_rule import (
    python_cwe_94_eval_exec_request_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_94_eval_exec_rule import (
    python_cwe_94_eval_exec_rule,
)
from local.cli.create_default_language_registry import create_default_language_registry

_SHIPPED_INTRAPROCEDURAL_RULES = (
    python_cwe_78_os_system_rule,
    python_cwe_94_eval_exec_rule,
    python_cwe_94_eval_exec_request_rule,
)


def _findings_and_proposals(rule: TaintRuleDefinition, source: str):
    manifest = create_rule_manifest(
        definition=rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=rule.analysis_profile_id,
        analysis_profile_version=rule.analysis_profile_version,
        release_state=RuleReleaseState.REVIEWED,
        limitations=("patcher coverage test",),
        evidence_references=("tests/unit/test_patcher_supported_rules.py",),
    )
    config = build_python_project_verification_config_from_rule_registry(
        registry=create_rule_registry((manifest,)),
        selected_rules=(RuleReference(rule.rule_id, rule.rule_version),),
        shell_profile=ShellProfile.POSIX_SH,
        process_platform_profile=ProcessPlatformProfile.POSIX,
        allow_experimental=False,
    )
    payload = source.encode("utf-8")
    snapshot = FileSnapshot(
        path="app.py",
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([n for n in source.split("\n") if n.strip()]),
        sha256=hashlib.sha256(payload).hexdigest(),
    )
    module: ProjectModule = create_project_module(
        snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
    )
    result = PythonProjectVerifier(config).analyze(((snapshot, module),))
    inner = result.verification_result
    findings = () if inner is None else inner.findings
    plugin = PythonPatcherPlugin()
    return findings, [
        plugin.propose(snapshot, module, result, finding) for finding in findings
    ]


class ShippedRuleCoverageTests(unittest.TestCase):
    def test_every_shipped_intraprocedural_rule_is_supported(self) -> None:
        """A new rule, or a bumped version, must move this set with it."""

        for factory in _SHIPPED_INTRAPROCEDURAL_RULES:
            rule = factory()
            with self.subTest(rule=f"{rule.rule_id}@{rule.rule_version}"):
                self.assertIn(
                    (rule.rule_id, rule.rule_version, rule.cwe_id),
                    SUPPORTED_RULES,
                    "this rule detects findings the patcher would refuse; add "
                    "it to SUPPORTED_RULES or record why it is excluded",
                )

    def test_the_plugin_identity_covers_the_supported_set(self) -> None:
        """The fingerprint must actually be computed over the supported set.

        Rebuilding the payload *with* the rules and requiring it to equal the
        shipped constant is what proves they are in there. Comparing against a
        payload with a rule added would pass either way.
        """

        import json

        import core_engine.patchers.languages.python.python_patcher_plugin as plugin

        recomputed = hashlib.sha256(
            json.dumps(
                {
                    "plugin_id": PythonPatcherPlugin.plugin_id,
                    "plugin_version": PythonPatcherPlugin.plugin_version,
                    "strategies": [
                        [plugin.SHLEX_STRATEGY_ID, plugin.SHLEX_STRATEGY_VERSION],
                        [plugin.BLOCK_STRATEGY_ID, plugin.BLOCK_STRATEGY_VERSION],
                        [plugin.RANDOM_STRATEGY_ID, plugin.RANDOM_STRATEGY_VERSION],
                        [plugin.ESCAPE_STRATEGY_ID, plugin.ESCAPE_STRATEGY_VERSION],
                        [plugin.QUERY_STRATEGY_ID, plugin.QUERY_STRATEGY_VERSION],
                        [plugin.WITH_STRATEGY_ID, plugin.WITH_STRATEGY_VERSION],
                        [plugin.INITIALIZE_STRATEGY_ID, plugin.INITIALIZE_STRATEGY_VERSION],
                        [plugin.ENTRY_STRATEGY_ID, plugin.ENTRY_STRATEGY_VERSION],
                    ],
                    "containment_supported_rules": sorted(
                        list(value) for value in SUPPORTED_RULES
                    ),
                },
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        self.assertEqual(PythonPatcherPlugin.semantic_sha256, recomputed)


class RequestSourceRepairTests(unittest.TestCase):
    _REQUEST_EXEC = (
        "from flask import request\n\n\ndef h():\n"
        "    v = request.form.get('q')\n    exec(v)\n"
    )

    def test_a_request_source_finding_gets_a_containment_proposal(self) -> None:
        findings, proposals = _findings_and_proposals(
            python_cwe_94_eval_exec_request_rule(), self._REQUEST_EXEC
        )
        self.assertEqual(1, len(findings))
        self.assertEqual(1, len(proposals[0]))
        self.assertEqual(
            "AEGIS.PATCH.PYTHON.BLOCK-UNSAFE-SINK",
            proposals[0][0].codemod_strategy_id,
        )

    def test_the_frozen_rule_still_gets_the_same_proposal(self) -> None:
        findings, proposals = _findings_and_proposals(
            python_cwe_94_eval_exec_rule(),
            "def h():\n    v = input()\n    eval(v)\n",
        )
        self.assertEqual(1, len(findings))
        self.assertEqual(1, len(proposals[0]))
        self.assertEqual(
            "AEGIS.PATCH.PYTHON.BLOCK-UNSAFE-SINK",
            proposals[0][0].codemod_strategy_id,
        )

    def test_containment_replaces_the_sink_with_inert_data(self) -> None:
        _, proposals = _findings_and_proposals(
            python_cwe_94_eval_exec_request_rule(), self._REQUEST_EXEC
        )
        self.assertEqual("None", proposals[0][0].replacement_source)


if __name__ == "__main__":
    unittest.main()
