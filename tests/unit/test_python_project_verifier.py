"""M17C: real end-to-end test for the PythonProjectVerifier orchestrator.

Proves the productized orchestrator -- not a test harness -- assembles a
valid ProjectVerificationResult from real source, covering both pipelines
in one run (M17B nodal point 1). Multi-file/multi-candidate stress coverage
is a separate, later phase (M17D); this file proves the orchestrator works
at all, end to end, against real Z3-backed analysis.
"""

import hashlib
import unittest

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers import (
    ProcessPlatformProfile,
    VerificationExecutionStatus,
)
from core_engine.verifiers.interprocedural_rules import (
    python_interprocedural_cwe78_shell_rule,
)
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.neutralization import ShellProfile
from core_engine.verifiers.project_verification import (
    PROJECT_VERIFICATION_SCHEMA_VERSION,
    ProjectVerificationCompleteness,
    PythonProjectVerificationConfig,
    project_verification_result_contract_error,
    python_project_verification_config_id,
)
from core_engine.verifiers.rules import TaintRuleDefinition
from core_engine.verifiers.rules.languages.python import python_cwe_78_os_system_rule

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))
RULE_SCHEMA = "0.1.0"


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


class PythonProjectVerifierTests(unittest.TestCase):
    def test_all_reviewed_subprocess_shell_apis_produce_findings(self) -> None:
        config = _config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),)
        )
        for api in ("Popen", "call", "check_call", "check_output", "run"):
            with self.subTest(api=api):
                source = (
                    "import subprocess\n"
                    "def target(cmd):\n"
                    f"    subprocess.{api}(cmd, shell=True)\n\n"
                    "def entry(value):\n"
                    "    target(value)\n\n"
                    "entry(input())\n"
                )
                result = PythonProjectVerifier(config).analyze(
                    (_module(f"api_{api.lower()}", source),)
                )
                self.assertEqual(len(result.findings), 1)
                self.assertEqual(
                    result.findings[0].evidence.sink_target_path,
                    ("subprocess", api),
                )
                self.assertFalse(
                    any(
                        limitation.reason_code.startswith("family_coverage_")
                        for limitation in result.limitations
                    )
                )

    def test_full_run_combines_both_pipelines_and_finds_both_violations(self) -> None:
        interprocedural_source = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        intraprocedural_source = (
            "import os\ndef run():\n    command = input()\n    os.system(command)\n"
        )
        config = _config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),),
            intraprocedural_rules=(python_cwe_78_os_system_rule(),),
        )
        verifier = PythonProjectVerifier(config)
        result = verifier.analyze(
            (
                _module("app", interprocedural_source),
                _module("standalone", intraprocedural_source),
            )
        )

        self.assertIsNone(project_verification_result_contract_error(result))
        self.assertEqual(len(result.project_input.modules), 2)
        self.assertIsNotNone(result.multi_hop_result_id)
        self.assertEqual(len(result.rule_results), 1)
        self.assertGreaterEqual(len(result.findings), 1)
        self.assertIsNotNone(result.verification_result)
        assert result.verification_result is not None
        self.assertGreaterEqual(len(result.verification_result.findings), 1)
        # execution_status is structurally PARTIAL (M12 control_kinds gap,
        # VER-69) -- proven, not assumed.
        self.assertIs(result.execution_status, VerificationExecutionStatus.PARTIAL)

    def test_interprocedural_only_run_has_no_verification_result(self) -> None:
        source = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        config = _config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),)
        )
        result = PythonProjectVerifier(config).analyze((_module("app", source),))

        self.assertIsNone(project_verification_result_contract_error(result))
        self.assertIsNone(result.verification_result)
        self.assertGreaterEqual(len(result.findings), 1)

    def test_interprocedural_source_must_be_proven_builtin_input(self) -> None:
        fixtures = (
            (
                "import subprocess\ndef input():\n    return 'safe'\n"
                "def target(cmd):\n    subprocess.run(cmd, shell=True)\n"
                "def entry(x):\n    target(x)\nentry(input())\n"
            ),
            (
                "import subprocess\ninput = lambda: 'safe'\n"
                "def target(cmd):\n    subprocess.run(cmd, shell=True)\n"
                "def entry(x):\n    target(x)\nentry(input())\n"
            ),
        )
        config = _config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),)
        )

        for index, source in enumerate(fixtures):
            with self.subTest(index=index):
                result = PythonProjectVerifier(config).analyze(
                    (_module(f"shadowed_{index}", source),)
                )
                self.assertEqual(result.findings, ())
                self.assertTrue(
                    any(
                        limitation.reason_code
                        == "builtin_source_identity_not_proven"
                        for limitation in result.limitations
                    )
                )

    def test_untrusted_subprocess_identity_is_explicitly_partial(self) -> None:
        source = (
            "import subprocess\n"
            "class Dummy:\n    def run(self, *args, **kwargs):\n        return None\n"
            "def target(cmd):\n"
            "    subprocess = Dummy()\n"
            "    subprocess.run(cmd, shell=True)\n"
            "def entry(x):\n    target(x)\n"
            "entry(input())\n"
        )
        config = _config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),)
        )

        result = PythonProjectVerifier(config).analyze((_module("rebound", source),))

        self.assertEqual(result.findings, ())
        self.assertIs(result.completeness, ProjectVerificationCompleteness.PARTIAL)
        self.assertTrue(
            any(
                limitation.reason_code == "process_execution_partial"
                for limitation in result.limitations
            )
        )

    def test_intraprocedural_only_run_has_no_interprocedural_side(self) -> None:
        source = (
            "import os\ndef run():\n    command = input()\n    os.system(command)\n"
        )
        config = _config(intraprocedural_rules=(python_cwe_78_os_system_rule(),))
        result = PythonProjectVerifier(config).analyze((_module("app", source),))

        self.assertIsNone(project_verification_result_contract_error(result))
        self.assertIsNone(result.multi_hop_result_id)
        self.assertEqual(result.rule_results, ())
        self.assertEqual(result.findings, ())
        self.assertIsNotNone(result.verification_result)

    def test_clean_project_has_no_findings_and_can_be_complete(self) -> None:
        source = "def run():\n    return 1\n"
        config = _config(
            interprocedural_rules=(python_interprocedural_cwe78_shell_rule(),),
            intraprocedural_rules=(python_cwe_78_os_system_rule(),),
        )
        result = PythonProjectVerifier(config).analyze((_module("app", source),))

        self.assertIsNone(project_verification_result_contract_error(result))
        self.assertEqual(result.findings, ())
        assert result.verification_result is not None
        self.assertEqual(result.verification_result.findings, ())

    def test_intraprocedural_taint_uncertainty_is_not_reported_complete(self) -> None:
        source = (
            "import os\n"
            "def run():\n"
            "    exec('value = 1')\n"
            "    os.system(input())\n"
        )
        config = _config(intraprocedural_rules=(python_cwe_78_os_system_rule(),))

        result = PythonProjectVerifier(config).analyze((_module("partial", source),))

        self.assertIsNone(project_verification_result_contract_error(result))
        self.assertIs(result.completeness, ProjectVerificationCompleteness.PARTIAL)
        self.assertIs(result.execution_status, VerificationExecutionStatus.PARTIAL)
        assert result.verification_result is not None
        rule_evaluation = result.verification_result.rule_evaluations[0]
        self.assertIs(
            rule_evaluation.execution_status,
            VerificationExecutionStatus.PARTIAL,
        )
        self.assertTrue(
            any(reason.startswith("taint:") for reason in rule_evaluation.uncertainty_reasons)
        )

    def test_partial_rule_keeps_independently_proven_sat_finding(self) -> None:
        vulnerable = (
            "import os\n"
            "def run():\n"
            "    os.system(input())\n"
        )
        uncertain = (
            "import os\n"
            "def run():\n"
            "    exec('value = 1')\n"
            "    os.system(input())\n"
        )
        config = _config(intraprocedural_rules=(python_cwe_78_os_system_rule(),))

        result = PythonProjectVerifier(config).analyze(
            (_module("vulnerable", vulnerable), _module("uncertain", uncertain))
        )

        self.assertIsNone(project_verification_result_contract_error(result))
        assert result.verification_result is not None
        self.assertEqual(len(result.verification_result.findings), 1)
        self.assertIs(
            result.verification_result.rule_evaluations[0].execution_status,
            VerificationExecutionStatus.PARTIAL,
        )

    def test_multiple_interprocedural_rules_is_an_explicit_limitation(self) -> None:
        from dataclasses import replace

        rule = python_interprocedural_cwe78_shell_rule()
        second_rule = replace(rule, rule_version="2.0.0")
        config = _config(interprocedural_rules=(rule, second_rule))
        with self.assertRaises(VerifierContractError):
            PythonProjectVerifier(config).analyze(
                (_module("app", "def run():\n    return 1\n"),)
            )


if __name__ == "__main__":
    unittest.main()
