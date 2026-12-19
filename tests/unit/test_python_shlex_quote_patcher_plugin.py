"""Phase 2 slice 1: real AST-substitution proposals for local CWE-78."""

import hashlib
import unittest

from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.patchers.contracts import patch_proposal_contract_error
from core_engine.patchers.languages.python import PythonShlexQuotePatcherPlugin
from core_engine.patchers.registry import create_patcher_registry, get_patcher_plugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers import ProcessPlatformProfile
from core_engine.verifiers.interprocedural_rules import (
    python_interprocedural_cwe78_shell_rule,
)
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.neutralization import ShellProfile
from core_engine.verifiers.project_verification import (
    PROJECT_VERIFICATION_SCHEMA_VERSION,
    PythonProjectVerificationConfig,
    python_project_verification_config_id,
)
from core_engine.verifiers.rules import TaintRuleDefinition
from core_engine.verifiers.rules.languages.python import python_cwe_78_os_system_rule

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))
PATCHER_REGISTRY = create_patcher_registry((PythonShlexQuotePatcherPlugin(),))


def _snapshot(module_id: str, content: bytes) -> FileSnapshot:
    return FileSnapshot(
        path=f"C:\\validated\\{module_id.replace('.', '_')}.py",
        content=content,
        size_bytes=len(content),
        non_empty_line_count=sum(bool(line.strip()) for line in content.splitlines()),
        sha256=hashlib.sha256(content).hexdigest(),
    )


def _module(module_id: str, source: str) -> tuple[FileSnapshot, ProjectModule]:
    content = source.encode("utf-8")
    snapshot = _snapshot(module_id, content)
    module = create_project_module(
        snapshot, f"{module_id}.py", LanguageId.PYTHON, PYTHON_REGISTRY
    )
    return snapshot, module


def _config(
    interprocedural_rules: tuple[TaintRuleDefinition, ...] = (),
    intraprocedural_rules: tuple[TaintRuleDefinition, ...] = (),
) -> PythonProjectVerificationConfig:
    shell_profile = ShellProfile.POSIX_SH
    platform_profile = ProcessPlatformProfile.POSIX
    config_id = python_project_verification_config_id(
        PROJECT_VERIFICATION_SCHEMA_VERSION,
        LanguageId.PYTHON,
        interprocedural_rules,
        intraprocedural_rules,
        shell_profile,
        platform_profile,
    )
    return PythonProjectVerificationConfig(
        config_schema_version=PROJECT_VERIFICATION_SCHEMA_VERSION,
        config_id=config_id,
        language_id=LanguageId.PYTHON,
        interprocedural_rules=interprocedural_rules,
        intraprocedural_rules=intraprocedural_rules,
        shell_profile=shell_profile,
        process_platform_profile=platform_profile,
    )


_LOCAL_CONFIG = _config(intraprocedural_rules=(python_cwe_78_os_system_rule(),))


def _analyze(module_id: str, source: str):
    snapshot, module = _module(module_id, source)
    result = PythonProjectVerifier(_LOCAL_CONFIG).analyze(((snapshot, module),))
    return snapshot, module, result


class PythonShlexQuotePatcherPluginTests(unittest.TestCase):
    def test_trusted_import_produces_one_valid_wrap_proposal(self) -> None:
        source = (
            "import os\nimport shlex\n"
            "def run():\n    command = input()\n    os.system(command)\n"
        )
        snapshot, module, result = _analyze("trusted", source)
        assert result.verification_result is not None
        self.assertEqual(len(result.verification_result.findings), 1)
        finding = result.verification_result.findings[0]

        plugin = get_patcher_plugin(PATCHER_REGISTRY, LanguageId.PYTHON)
        proposals = plugin.propose(snapshot, module, result, finding)

        self.assertEqual(len(proposals), 1)
        proposal = proposals[0]
        self.assertIsNone(patch_proposal_contract_error(proposal))
        self.assertEqual(proposal.finding_id, finding.finding_id)
        self.assertEqual(proposal.target_span, finding.evidence.sink_span)
        self.assertEqual(
            proposal.replacement_source, "os.system(shlex.quote(command))"
        )

    def test_patched_source_reverifies_clean(self) -> None:
        source = (
            "import os\nimport shlex\n"
            "def run():\n    command = input()\n    os.system(command)\n"
        )
        snapshot, module, result = _analyze("clean_after_patch", source)
        assert result.verification_result is not None
        finding = result.verification_result.findings[0]
        plugin = get_patcher_plugin(PATCHER_REGISTRY, LanguageId.PYTHON)
        proposal = plugin.propose(snapshot, module, result, finding)[0]

        span = proposal.target_span
        patched_source = (
            snapshot.content[: span.start_byte]
            + proposal.replacement_source.encode("utf-8")
            + snapshot.content[span.end_byte :]
        ).decode("utf-8")

        _, _, patched_result = _analyze("clean_after_patch", patched_source)
        assert patched_result.verification_result is not None
        self.assertEqual(patched_result.verification_result.findings, ())

    def test_missing_shlex_import_yields_no_proposal(self) -> None:
        source = "import os\ndef run():\n    command = input()\n    os.system(command)\n"
        snapshot, module, result = _analyze("no_shlex", source)
        assert result.verification_result is not None
        finding = result.verification_result.findings[0]

        plugin = get_patcher_plugin(PATCHER_REGISTRY, LanguageId.PYTHON)
        proposals = plugin.propose(snapshot, module, result, finding)

        self.assertEqual(proposals, ())

    def test_shadowed_shlex_yields_no_proposal(self) -> None:
        source = (
            "import os\nimport shlex\n"
            "def run(shlex):\n    command = input()\n    os.system(command)\n"
        )
        snapshot, module, result = _analyze("shadowed_shlex", source)
        assert result.verification_result is not None
        finding = result.verification_result.findings[0]

        plugin = get_patcher_plugin(PATCHER_REGISTRY, LanguageId.PYTHON)
        proposals = plugin.propose(snapshot, module, result, finding)

        self.assertEqual(proposals, ())

    def test_interprocedural_finding_is_not_a_supported_target(self) -> None:
        source = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(value):\n"
            "    target(value)\n\n"
            "entry(input())\n"
        )
        config = _config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),)
        )
        snapshot, module = _module("interprocedural", source)
        result = PythonProjectVerifier(config).analyze(((snapshot, module),))
        self.assertGreaterEqual(len(result.findings), 1)
        finding = result.findings[0]

        plugin = get_patcher_plugin(PATCHER_REGISTRY, LanguageId.PYTHON)
        proposals = plugin.propose(snapshot, module, result, finding)

        self.assertEqual(proposals, ())

    def test_mismatched_module_yields_no_proposal(self) -> None:
        source = (
            "import os\nimport shlex\n"
            "def run():\n    command = input()\n    os.system(command)\n"
        )
        snapshot, _module_owner, result = _analyze("owner", source)
        assert result.verification_result is not None
        finding = result.verification_result.findings[0]
        _, other_module = _module("impostor", source)

        plugin = get_patcher_plugin(PATCHER_REGISTRY, LanguageId.PYTHON)
        proposals = plugin.propose(snapshot, other_module, result, finding)

        self.assertEqual(proposals, ())


if __name__ == "__main__":
    unittest.main()
