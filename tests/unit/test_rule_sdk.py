from __future__ import annotations

import hashlib
import unittest
from dataclasses import FrozenInstanceError, replace

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import (
    LanguageId,
    ProjectSource,
    create_language_registry,
    parse_project_sources,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_intraprocedural_analysis_components import (
    python_intraprocedural_analysis_components,
)
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.neutralization import ShellProfile
from core_engine.verifiers.process_execution import ProcessPlatformProfile
from core_engine.verifiers.rule_sdk import (
    RULE_REGISTRY_SCHEMA_VERSION,
    RulePipelineKind,
    RuleReference,
    RuleRegistry,
    RuleReleaseState,
    build_python_project_verification_config_from_rule_registry,
    create_rule_manifest,
    create_rule_registry,
    get_rule_manifest,
    validate_rule_manifest,
)
from core_engine.verifiers.rules import (
    TaintRuleDefinition,
    TaintRuleSink,
    taint_rule_definition_sha256,
)
from core_engine.verifiers.rules.constants import TAINT_RULE_SCHEMA_VERSION
from core_engine.verifiers.rules.languages.python import python_cwe_78_os_system_rule
from core_engine.verifiers.rules.languages.python.analysis_profile_constants import (
    PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE,
    PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE_VERSION,
)
from core_engine.verifiers.taint import TaintPolicy
from local.cli.cli_default_project_verification_config import (
    cli_default_project_verification_config,
)
from local.cli.cli_default_rule_registry import cli_default_rule_registry
from local.cli.cli_reviewed_rule_registry import cli_reviewed_rule_registry
from local.cli.cli_rule_policy_lock import (
    CLI_REVIEWED_RULE_MANIFEST_LOCKS,
    CLI_REVIEWED_RULE_REGISTRY_ID,
    CLI_RULE_POLICY_CONFIG_ID,
    CLI_RULE_POLICY_REGISTRY_ID,
    CLI_RULE_POLICY_VERSION,
)


def _experimental_os_system_rule() -> TaintRuleDefinition:
    return TaintRuleDefinition(
        rule_schema_version=TAINT_RULE_SCHEMA_VERSION,
        rule_id="TEST.PYTHON.CWE-78.OS-SYSTEM",
        rule_version="0.1.0",
        cwe_id="CWE-78",
        language_id=LanguageId.PYTHON,
        title="Test-only input-to-os.system rule",
        analysis_profile_id=PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE,
        analysis_profile_version=PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE_VERSION,
        taint_policy=TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="test.python.cwe-78.os-system.input",
            policy_version="0.1.0",
            source_call_targets=(("input",),),
            sink_call_targets=(("os", "system"),),
        ),
        sinks=(
            TaintRuleSink(target_path=("os", "system"), argument_indices=(0,)),
        ),
    )


def _experimental_os_system_manifest():
    return create_rule_manifest(
        definition=_experimental_os_system_rule(),
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE,
        analysis_profile_version=PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE_VERSION,
        release_state=RuleReleaseState.EXPERIMENTAL,
        limitations=(
            "Test fixture intentionally has no reviewed Finding profile.",
        ),
        evidence_references=(),
    )


class RuleManifestTests(unittest.TestCase):
    def test_manifest_is_deterministic_immutable_and_semantically_bound(self) -> None:
        first = _experimental_os_system_manifest()
        second = _experimental_os_system_manifest()

        self.assertEqual(first, second)
        self.assertEqual(
            first.definition_sha256,
            taint_rule_definition_sha256(first.definition),
        )
        with self.assertRaises(FrozenInstanceError):
            first.manifest_id = "0" * 64  # type: ignore[misc]

    def test_tampered_manifest_digest_is_rejected(self) -> None:
        manifest = _experimental_os_system_manifest()

        with self.assertRaises(VerifierContractError):
            validate_rule_manifest(replace(manifest, manifest_id="0" * 64))
        with self.assertRaises(VerifierContractError):
            validate_rule_manifest(replace(manifest, definition_sha256="0" * 64))

    def test_reviewed_manifest_requires_evidence(self) -> None:
        with self.assertRaises(VerifierContractError):
            create_rule_manifest(
                definition=python_cwe_78_os_system_rule(),
                pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
                analysis_profile_id=(
                    python_cwe_78_os_system_rule().analysis_profile_id
                ),
                analysis_profile_version=(
                    python_cwe_78_os_system_rule().analysis_profile_version
                ),
                release_state=RuleReleaseState.REVIEWED,
                limitations=("Bounded test profile.",),
                evidence_references=(),
            )

    def test_definition_digest_changes_when_rule_semantics_change(self) -> None:
        rule = _experimental_os_system_rule()
        changed = replace(rule, title="Changed rule semantics require a new digest")

        self.assertNotEqual(
            taint_rule_definition_sha256(rule),
            taint_rule_definition_sha256(changed),
        )


class RuleRegistryTests(unittest.TestCase):
    def test_product_registry_contains_only_closed_reviewed_profiles(self) -> None:
        manifests = tuple(cli_default_rule_registry().manifests.values())

        self.assertEqual(tuple(item.definition.cwe_id for item in manifests), (
            "CWE-78",
            "CWE-78",
            "CWE-94",
        ))
        expected_versions = ("2.0.0", "1.0.0", "1.0.0")
        for manifest, expected_version in zip(
            manifests, expected_versions, strict=True
        ):
            self.assertIs(manifest.release_state, RuleReleaseState.REVIEWED)
            self.assertEqual(manifest.definition.rule_version, expected_version)
            self.assertIn(
                "docs/evidence/verifier-rule-closure-milestone-20-2026-08-23.md",
                manifest.evidence_references,
            )

    def test_registry_orders_resolves_and_defensively_freezes_manifests(self) -> None:
        registry = cli_default_rule_registry()
        references = tuple(registry.manifests)

        self.assertEqual(
            references,
            tuple(sorted(references, key=lambda item: (item.rule_id, item.rule_version))),
        )
        resolved = get_rule_manifest(
            registry,
            RuleReference("AEGIS.PYTHON.CWE-78.OS-SYSTEM", "1.0.0"),
        )
        self.assertEqual(resolved.definition, python_cwe_78_os_system_rule())
        with self.assertRaises(TypeError):
            registry.manifests[references[0]] = resolved  # type: ignore[index]

    def test_registry_rejects_duplicate_identity(self) -> None:
        manifest = _experimental_os_system_manifest()

        with self.assertRaises(VerifierContractError):
            create_rule_registry((manifest, manifest))

    def test_registry_identity_is_independent_of_manifest_input_order(self) -> None:
        production = tuple(cli_default_rule_registry().manifests.values())

        first = create_rule_registry(production)
        second = create_rule_registry(tuple(reversed(production)))

        self.assertEqual(first.registry_id, second.registry_id)
        self.assertEqual(tuple(first.manifests), tuple(second.manifests))

    def test_registry_rejects_unregistered_exact_version(self) -> None:
        registry = cli_default_rule_registry()

        with self.assertRaises(VerifierContractError):
            get_rule_manifest(
                registry,
                RuleReference("AEGIS.PYTHON.CWE-78.OS-SYSTEM", "9.9.9"),
            )

    def test_registry_lookup_rejects_malformed_reference_before_hashing(self) -> None:
        registry = cli_default_rule_registry()
        malformed = RuleReference([], "1.0.0")  # type: ignore[arg-type]

        with self.assertRaises(VerifierContractError):
            get_rule_manifest(registry, malformed)

    def test_direct_registry_construction_copies_the_source_mapping(self) -> None:
        created = create_rule_registry((_experimental_os_system_manifest(),))
        source = dict(created.manifests)
        direct = RuleRegistry(
            registry_schema_version=RULE_REGISTRY_SCHEMA_VERSION,
            registry_id=created.registry_id,
            manifests=source,
        )

        source.clear()
        self.assertEqual(len(direct.manifests), 1)


class RuleSdkProjectConfigTests(unittest.TestCase):
    def test_cli_real_rules_are_materialized_from_the_reviewed_registry(self) -> None:
        config = cli_default_project_verification_config()

        self.assertEqual(
            tuple(rule.rule_id for rule in config.interprocedural_rules),
            ("AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND",),
        )

    def test_closed_product_policy_matches_every_pinned_identity(self) -> None:
        base = cli_default_rule_registry()
        registry = cli_reviewed_rule_registry()
        config = cli_default_project_verification_config()
        manifest_locks = tuple(
            (
                reference.rule_id,
                reference.rule_version,
                manifest.definition_sha256,
                manifest.manifest_id,
            )
            for reference, manifest in registry.manifests.items()
        )

        self.assertEqual(CLI_RULE_POLICY_VERSION, "4.1.0")
        self.assertEqual(base.registry_id, CLI_RULE_POLICY_REGISTRY_ID)
        self.assertEqual(registry.registry_id, CLI_REVIEWED_RULE_REGISTRY_ID)
        self.assertEqual(manifest_locks, CLI_REVIEWED_RULE_MANIFEST_LOCKS)
        self.assertEqual(config.config_id, CLI_RULE_POLICY_CONFIG_ID)
        self.assertEqual(
            sorted(rule.rule_id for rule in config.intraprocedural_rules),
            [
                "AEGIS.PYTHON.CWE-22.FILE-OPEN",
                "AEGIS.PYTHON.CWE-259.HARDCODED-CREDENTIAL",
                "AEGIS.PYTHON.CWE-330.MODULE-RANDOM-STORE",
                "AEGIS.PYTHON.CWE-427.SYS-PATH",
                "AEGIS.PYTHON.CWE-457.UNINITIALIZED-READ",
                "AEGIS.PYTHON.CWE-772.RESOURCE-RELEASE",
                "AEGIS.PYTHON.CWE-78.OS-SYSTEM",
                "AEGIS.PYTHON.CWE-79.RESPONSE-RETURN",
                "AEGIS.PYTHON.CWE-89.CURSOR-EXECUTE",
                "AEGIS.PYTHON.CWE-94.EVAL-EXEC",
            ],
        )

    def test_experimental_rule_is_blocked_without_explicit_development_gate(
        self,
    ) -> None:
        manifest = _experimental_os_system_manifest()
        registry = create_rule_registry((manifest,))
        selected = (RuleReference("TEST.PYTHON.CWE-78.OS-SYSTEM", "0.1.0"),)

        with self.assertRaises(VerifierContractError):
            build_python_project_verification_config_from_rule_registry(
                registry,
                selected,
                ShellProfile.POSIX_SH,
                ProcessPlatformProfile.POSIX,
                False,
            )

    def test_config_identity_commits_to_rule_semantics_not_only_version(self) -> None:
        original_manifest = _experimental_os_system_manifest()
        changed_rule = replace(
            original_manifest.definition,
            title="Changed semantics under the same deliberately forged version",
        )
        changed_manifest = create_rule_manifest(
            definition=changed_rule,
            pipeline_kind=original_manifest.pipeline_kind,
            analysis_profile_id=original_manifest.analysis_profile_id,
            analysis_profile_version=original_manifest.analysis_profile_version,
            release_state=original_manifest.release_state,
            limitations=original_manifest.limitations,
            evidence_references=original_manifest.evidence_references,
        )
        reference = (RuleReference("TEST.PYTHON.CWE-78.OS-SYSTEM", "0.1.0"),)
        original_config = build_python_project_verification_config_from_rule_registry(
            create_rule_registry((original_manifest,)),
            reference,
            ShellProfile.POSIX_SH,
            ProcessPlatformProfile.POSIX,
            True,
        )
        changed_config = build_python_project_verification_config_from_rule_registry(
            create_rule_registry((changed_manifest,)),
            reference,
            ShellProfile.POSIX_SH,
            ProcessPlatformProfile.POSIX,
            True,
        )

        self.assertNotEqual(original_config.config_id, changed_config.config_id)

    def test_test_only_new_rule_runs_through_existing_project_pipeline(self) -> None:
        manifest = _experimental_os_system_manifest()
        registry = create_rule_registry((manifest,))
        config = build_python_project_verification_config_from_rule_registry(
            registry,
            (RuleReference("TEST.PYTHON.CWE-78.OS-SYSTEM", "0.1.0"),),
            ShellProfile.POSIX_SH,
            ProcessPlatformProfile.POSIX,
            True,
        )
        content = b"import os\n\ndef run():\n    os.system(input())\n"
        snapshot = FileSnapshot(
            path="C:\\validated\\app.py",
            content=content,
            size_bytes=len(content),
            non_empty_line_count=3,
            sha256=hashlib.sha256(content).hexdigest(),
        )
        parser_registry = create_language_registry((PythonLanguagePlugin(),))
        module = parse_project_sources(
            (ProjectSource(snapshot, "app.py", LanguageId.PYTHON),),
            parser_registry,
        )[0]

        result = PythonProjectVerifier(config).analyze(((snapshot, module),))

        self.assertIsNotNone(result.verification_result)
        self.assertEqual(
            result.verification_result.rule_evaluations[0].rule_id,  # type: ignore[union-attr]
            "TEST.PYTHON.CWE-78.OS-SYSTEM",
        )
        # It reaches a conclusion, and the conclusion is the vulnerability.
        # This used to stop at a limitation, because the neutralization slice
        # compared the *rule id* against the one shipped rule it knew. A rule
        # id is not a semantic property: this fixture declares the same
        # sources, the same sink and the same profile as the reviewed rule and
        # differs only in its name. The slice now gates on the profile and the
        # sink it actually depends on, so the SDK's promise -- add a rule, it
        # runs -- is true rather than true up to a string comparison.
        self.assertEqual((), result.limitations)
        self.assertEqual(
            ["TEST.PYTHON.CWE-78.OS-SYSTEM"],
            [
                finding.rule_id
                for finding in result.verification_result.findings  # type: ignore[union-attr]
            ],
        )

    def test_a_semantically_different_rule_cannot_borrow_that_profile(self) -> None:
        """Gating on the profile must not become gating on nothing.

        The frozen os.system profile was reviewed for one source family. A rule
        that names the profile but declares different sources is rejected
        outright -- not analyzed and reported with a limitation, which would
        let an unreviewed source set produce findings that look profile-backed.
        """

        borrowed = replace(
            _experimental_os_system_rule(),
            taint_policy=replace(
                _experimental_os_system_rule().taint_policy,
                source_call_targets=(("input",), ("os", "environ", "get")),
            ),
        )
        with self.assertRaises(VerifierContractError):
            python_intraprocedural_analysis_components(borrowed, ShellProfile.POSIX_SH)

    def test_closed_os_system_profile_proves_source_and_sink_identity(self) -> None:
        fixtures = {
            "missing_import": "def run():\n    os.system(input())\n",
            "module_alias": (
                "import os as operating_system\n"
                "def run():\n    operating_system.system(input())\n"
            ),
            "sink_rebound": (
                "import os\n"
                "class Dummy:\n    def system(self, value):\n        return value\n"
                "def run():\n    os = Dummy()\n    os.system(input())\n"
            ),
            "sink_parameter": (
                "import os\ndef run(os):\n    os.system(input())\n"
            ),
            "source_defined": (
                "import os\ndef input():\n    return 'safe'\n"
                "def run():\n    os.system(input())\n"
            ),
            "source_parameter": (
                "import os\ndef run(input):\n    os.system(input())\n"
            ),
            "wildcard_namespace": (
                "from example import *\nimport os\n"
                "def run():\n    os.system(input())\n"
            ),
        }
        config = cli_default_project_verification_config()
        parser_registry = create_language_registry((PythonLanguagePlugin(),))

        canonical = b"import os\ndef run():\n    os.system(input())\n"
        canonical_snapshot = FileSnapshot(
            path="C:\\validated\\canonical.py",
            content=canonical,
            size_bytes=len(canonical),
            non_empty_line_count=3,
            sha256=hashlib.sha256(canonical).hexdigest(),
        )
        canonical_module = parse_project_sources(
            (
                ProjectSource(
                    canonical_snapshot,
                    "canonical.py",
                    LanguageId.PYTHON,
                ),
            ),
            parser_registry,
        )[0]
        canonical_result = PythonProjectVerifier(config).analyze(
            ((canonical_snapshot, canonical_module),)
        )
        assert canonical_result.verification_result is not None
        self.assertEqual(
            tuple(
                finding.rule_id
                for finding in canonical_result.verification_result.findings
            ),
            ("AEGIS.PYTHON.CWE-78.OS-SYSTEM",),
        )

        for name, source in fixtures.items():
            with self.subTest(name=name):
                content = source.encode("utf-8")
                snapshot = FileSnapshot(
                    path=f"C:\\validated\\{name}.py",
                    content=content,
                    size_bytes=len(content),
                    non_empty_line_count=sum(
                        bool(line.strip()) for line in content.splitlines()
                    ),
                    sha256=hashlib.sha256(content).hexdigest(),
                )
                module = parse_project_sources(
                    (
                        ProjectSource(
                            snapshot,
                            f"{name}.py",
                            LanguageId.PYTHON,
                        ),
                    ),
                    parser_registry,
                )[0]
                result = PythonProjectVerifier(config).analyze(((snapshot, module),))
                assert result.verification_result is not None
                self.assertEqual(result.verification_result.findings, ())
                if name != "module_alias":
                    self.assertTrue(result.limitations)


if __name__ == "__main__":
    unittest.main()
