"""M18B: public CLI integration contracts, proved against real analysis.

Covers the 5-item scope exactly: PipelineStage.VERIFICATION, the CLI's v1
verification policy default config, SecurityVerdict + its pure derivation,
the v3 report projection/serialization, and the exit-code mapping policy.
Every ProjectVerificationResult used here comes from a real
PythonProjectVerifier.analyze() run against real source -- no hand-built
fixtures -- matching this project's no-mocked-pipeline-stages discipline.
None of this is wired into run_project_frontend/run_scan_command (M18C).
"""

import hashlib
import unittest

from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers import ProcessPlatformProfile, VerificationExecutionStatus
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.neutralization import ShellProfile
from core_engine.verifiers.project_verification import (
    ProjectVerificationCompleteness,
    ProjectVerificationResult,
)
from local.cli.cli_default_project_verification_config import (
    cli_default_project_verification_config,
)
from local.cli.constants import CLI_REPORT_SCHEMA_VERSION, CLI_REPORT_SCHEMA_VERSION_V3
from local.cli.derive_security_verdict import derive_security_verdict
from local.cli.exit_code import ExitCode
from local.cli.exit_code_for_security_verdict import exit_code_for_security_verdict
from local.cli.frontend_result import FrontendResult
from local.cli.frontend_result_to_dict import frontend_result_to_dict
from local.cli.frontend_result_to_dict_v3 import frontend_result_to_dict_v3
from local.cli.pipeline_stage import PipelineStage
from local.cli.security_verdict import SecurityVerdict
from local.cli.security_verdict_status import SecurityVerdictStatus

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


def _snapshot(module_id: str, content: bytes) -> FileSnapshot:
    return FileSnapshot(
        path=f"C:\\validated\\{module_id}.py",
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


class PipelineStageVerificationTests(unittest.TestCase):
    def test_verification_member_exists_with_expected_value(self) -> None:
        self.assertEqual(PipelineStage.VERIFICATION.value, "verification")

    def test_verification_is_not_selectable_through_the_inspect_stage_flag(
        self,
    ) -> None:
        from local.cli.build_argument_parser import build_argument_parser

        parser = build_argument_parser()
        with self.assertRaises(SystemExit):
            parser.parse_args(["inspect", "--stage", "verification"])


class CliDefaultProjectVerificationConfigTests(unittest.TestCase):
    def test_default_config_binds_eleven_closed_rules_and_posix_profiles(
        self,
    ) -> None:
        config = cli_default_project_verification_config()

        self.assertEqual(len(config.interprocedural_rules), 1)
        self.assertEqual(len(config.intraprocedural_rules), 10)
        self.assertEqual(
            sorted(rule.cwe_id for rule in config.intraprocedural_rules),
            [
                "CWE-22",
                "CWE-259",
                "CWE-330",
                "CWE-427",
                "CWE-457",
                "CWE-772",
                "CWE-78",
                "CWE-79",
                "CWE-89",
                "CWE-94",
            ],
        )
        self.assertEqual(config.shell_profile, ShellProfile.POSIX_SH)
        self.assertEqual(config.process_platform_profile, ProcessPlatformProfile.POSIX)
        self.assertEqual(config.language_id, LanguageId.PYTHON)

    def test_default_config_is_deterministic_across_calls(self) -> None:
        first = cli_default_project_verification_config()
        second = cli_default_project_verification_config()

        self.assertEqual(first.config_id, second.config_id)


class DeriveSecurityVerdictTests(unittest.TestCase):
    def test_none_result_derives_not_available(self) -> None:
        verdict = derive_security_verdict(None)

        self.assertEqual(verdict.status, SecurityVerdictStatus.NOT_AVAILABLE)
        self.assertEqual(verdict.finding_count, 0)
        self.assertIsNone(verdict.completeness)
        self.assertIsNone(verdict.execution_status)

    def test_real_run_with_a_violation_derives_findings_detected(self) -> None:
        source = (
            "import os\ndef run():\n    command = input()\n    os.system(command)\n"
        )
        modules = (_module("m", source),)
        config = cli_default_project_verification_config()
        verifier = PythonProjectVerifier(config)

        result = verifier.analyze(modules)
        verdict = derive_security_verdict(result)

        self.assertEqual(verdict.status, SecurityVerdictStatus.FINDINGS_DETECTED)
        self.assertGreater(verdict.finding_count, 0)
        self.assertIsInstance(verdict.completeness, ProjectVerificationCompleteness)
        self.assertIsInstance(verdict.execution_status, VerificationExecutionStatus)
        self.assertEqual(verdict.limitation_count, len(result.limitations))

    def test_real_run_with_no_violation_derives_no_findings_detected(self) -> None:
        source = "def run():\n    print('no sinks here')\n"
        modules = (_module("m", source),)
        config = cli_default_project_verification_config()
        verifier = PythonProjectVerifier(config)

        result = verifier.analyze(modules)
        verdict = derive_security_verdict(result)

        self.assertEqual(verdict.status, SecurityVerdictStatus.NO_FINDINGS_DETECTED)
        self.assertEqual(verdict.finding_count, 0)
        self.assertNotIn("safe", verdict.reason.lower())
        self.assertNotIn("clean", verdict.reason.lower())


class SecurityVerdictTruthTableTests(unittest.TestCase):
    """Every completeness x Finding-presence combination, real runs only.

    Self-recursion is the real, previously-verified (test_verifier_multi_hop)
    shape that drives MultiHopCompleteness -- and therefore
    ProjectVerificationCompleteness -- to PARTIAL; a literal, untainted sink
    argument keeps that recursive run Finding-free so PARTIAL and
    Finding-presence can be tested independently of each other.
    """

    def _analyze(self, source: str) -> ProjectVerificationResult:
        config = cli_default_project_verification_config()
        return PythonProjectVerifier(config).analyze((_module("m", source),))

    def test_partial_with_zero_findings_is_inconclusive(self) -> None:
        source = (
            "import subprocess\n"
            "def f(x):\n"
            "    f(x)\n"
            "    subprocess.run('literal', shell=False)\n\n"
            "f(input())\n"
        )
        result = self._analyze(source)
        self.assertIs(result.completeness, ProjectVerificationCompleteness.PARTIAL)
        self.assertEqual(len(result.findings), 0)

        verdict = derive_security_verdict(result)

        self.assertEqual(verdict.status, SecurityVerdictStatus.INCONCLUSIVE)
        self.assertEqual(verdict.finding_count, 0)
        self.assertEqual(
            exit_code_for_security_verdict(verdict), ExitCode.VERIFICATION_INCONCLUSIVE
        )

    def test_partial_with_local_finding_is_findings_detected(self) -> None:
        source = (
            "import os\n"
            "import subprocess\n"
            "def f(x):\n"
            "    f(x)\n"
            "    subprocess.run('literal', shell=False)\n\n"
            "f(input())\n\n"
            "def run_local():\n"
            "    command = input()\n"
            "    os.system(command)\n"
        )
        result = self._analyze(source)
        self.assertIs(result.completeness, ProjectVerificationCompleteness.PARTIAL)
        assert result.verification_result is not None
        self.assertGreater(len(result.verification_result.findings), 0)
        self.assertEqual(len(result.findings), 0)

        verdict = derive_security_verdict(result)

        self.assertEqual(verdict.status, SecurityVerdictStatus.FINDINGS_DETECTED)
        self.assertGreater(verdict.finding_count, 0)
        self.assertEqual(
            exit_code_for_security_verdict(verdict), ExitCode.FINDINGS_PRESENT
        )

    def test_partial_with_interprocedural_finding_is_findings_detected(self) -> None:
        source = (
            "import subprocess\n"
            "def f(x):\n"
            "    f(x)\n"
            "    subprocess.run(x, shell=True)\n\n"
            "f(input())\n"
        )
        result = self._analyze(source)
        self.assertIs(result.completeness, ProjectVerificationCompleteness.PARTIAL)
        self.assertGreater(len(result.findings), 0)

        verdict = derive_security_verdict(result)

        self.assertEqual(verdict.status, SecurityVerdictStatus.FINDINGS_DETECTED)
        self.assertGreater(verdict.finding_count, 0)
        self.assertEqual(
            exit_code_for_security_verdict(verdict), ExitCode.FINDINGS_PRESENT
        )

    def test_complete_with_zero_findings_is_no_findings_detected(self) -> None:
        source = "def run():\n    print('no sinks here')\n"
        result = self._analyze(source)
        self.assertIs(result.completeness, ProjectVerificationCompleteness.COMPLETE)
        self.assertEqual(len(result.findings), 0)

        verdict = derive_security_verdict(result)

        self.assertEqual(verdict.status, SecurityVerdictStatus.NO_FINDINGS_DETECTED)
        self.assertEqual(exit_code_for_security_verdict(verdict), ExitCode.SUCCESS)

    def test_unavailable_is_not_available(self) -> None:
        verdict = derive_security_verdict(None)

        self.assertEqual(verdict.status, SecurityVerdictStatus.NOT_AVAILABLE)
        self.assertEqual(exit_code_for_security_verdict(verdict), ExitCode.SUCCESS)


class FrontendResultToDictV3Tests(unittest.TestCase):
    def _frontend_result(self) -> FrontendResult:
        snapshot, module = _module("m", "def run():\n    pass\n")
        return FrontendResult(
            project_root="C:\\validated",
            language_id=LanguageId.PYTHON,
            completed_stage=PipelineStage.PARSERS,
            relative_paths=("m.py",),
            snapshots=(snapshot,),
            modules=(module,),
            call_graph=None,
            warnings=(),
        )

    def test_v3_report_carries_the_v3_schema_version_and_verdict_fields(self) -> None:
        result = self._frontend_result()
        verdict = derive_security_verdict(None)

        report = frontend_result_to_dict_v3(result, "inspect", 20, verdict)

        self.assertEqual(report["schema_version"], CLI_REPORT_SCHEMA_VERSION_V3)
        self.assertEqual(
            report["coverage"]["security_verdict"],
            SecurityVerdictStatus.NOT_AVAILABLE.value,
        )
        self.assertEqual(report["coverage"]["finding_count"], 0)
        self.assertIn("completeness", report["coverage"])
        self.assertIn("execution_status", report["coverage"])
        self.assertIn("limitation_count", report["coverage"])
        self.assertEqual(
            report["coverage"]["completed_through"], result.completed_stage.value
        )

    def test_v2_report_is_unaffected_by_v3s_existence(self) -> None:
        result = self._frontend_result()

        report = frontend_result_to_dict(result, "inspect", 20)

        self.assertEqual(report["schema_version"], CLI_REPORT_SCHEMA_VERSION)
        self.assertEqual(report["coverage"]["security_verdict"], "not_available")


class ExitCodeForSecurityVerdictTests(unittest.TestCase):
    def test_findings_detected_maps_to_findings_present_exit_code(self) -> None:
        verdict = SecurityVerdict(
            status=SecurityVerdictStatus.FINDINGS_DETECTED,
            reason="test",
            finding_count=1,
            completeness=None,
            execution_status=None,
            limitation_count=0,
        )

        self.assertEqual(
            exit_code_for_security_verdict(verdict), ExitCode.FINDINGS_PRESENT
        )
        self.assertEqual(int(ExitCode.FINDINGS_PRESENT), 1)

    def test_not_available_maps_to_success(self) -> None:
        verdict = derive_security_verdict(None)

        self.assertEqual(exit_code_for_security_verdict(verdict), ExitCode.SUCCESS)

    def test_no_findings_detected_maps_to_success(self) -> None:
        source = "def run():\n    print('no sinks here')\n"
        modules = (_module("m", source),)
        config = cli_default_project_verification_config()
        verifier = PythonProjectVerifier(config)
        result = verifier.analyze(modules)
        verdict = derive_security_verdict(result)

        self.assertEqual(verdict.status, SecurityVerdictStatus.NO_FINDINGS_DETECTED)
        self.assertEqual(exit_code_for_security_verdict(verdict), ExitCode.SUCCESS)


if __name__ == "__main__":
    unittest.main()
