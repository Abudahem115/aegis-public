from __future__ import annotations

import hashlib
import unittest
from dataclasses import replace

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import (
    LanguageId,
    ProjectSource,
    create_language_registry,
    parse_project_sources,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers.contracts import SolverResult
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.neutralization import (
    AnalysisContextKind,
    ShellProfile,
    python_code_execution_context,
    validate_analysis_context,
)
from core_engine.verifiers.process_execution import ProcessPlatformProfile
from core_engine.verifiers.rule_catalog import (
    python_cwe_94_eval_exec_manifest,
)
from core_engine.verifiers.rule_sdk import (
    RulePipelineKind,
    RuleReference,
    RuleReleaseState,
    build_python_project_verification_config_from_rule_registry,
    create_rule_manifest,
    create_rule_registry,
)
from core_engine.verifiers.rules.languages.python.analysis_profile_constants import (
    PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE,
    PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE_VERSION,
)
from local.cli.cli_default_rule_registry import cli_default_rule_registry

_REFERENCE = RuleReference("AEGIS.PYTHON.CWE-94.EVAL-EXEC", "1.0.0")


def _module(source: str):
    content = source.encode("utf-8")
    snapshot = FileSnapshot(
        path="C:\\validated\\app.py",
        content=content,
        size_bytes=len(content),
        non_empty_line_count=sum(bool(line.strip()) for line in source.splitlines()),
        sha256=hashlib.sha256(content).hexdigest(),
    )
    parser_registry = create_language_registry((PythonLanguagePlugin(),))
    module = parse_project_sources(
        (ProjectSource(snapshot, "app.py", LanguageId.PYTHON),),
        parser_registry,
    )[0]
    return snapshot, module


def _reviewed_config():
    return build_python_project_verification_config_from_rule_registry(
        create_rule_registry((python_cwe_94_eval_exec_manifest(),)),
        (_REFERENCE,),
        ShellProfile.POSIX_SH,
        ProcessPlatformProfile.POSIX,
        False,
    )


class PythonCwe94RuleSdkTests(unittest.TestCase):
    def test_manifest_is_reviewed_authoritative_and_product_default(
        self,
    ) -> None:
        manifest = python_cwe_94_eval_exec_manifest()

        self.assertIs(manifest.release_state, RuleReleaseState.REVIEWED)
        self.assertIs(manifest.pipeline_kind, RulePipelineKind.INTRAPROCEDURAL_TAINT)
        self.assertEqual(manifest.definition.cwe_id, "CWE-94")
        self.assertIn(
            "https://cwe.mitre.org/data/definitions/94.html",
            manifest.evidence_references,
        )
        self.assertIn(_REFERENCE, cli_default_rule_registry().manifests)

    def test_reviewed_rule_materializes_without_experimental_gate(self) -> None:
        config = _reviewed_config()

        self.assertEqual(
            tuple(rule.rule_id for rule in config.intraprocedural_rules),
            ("AEGIS.PYTHON.CWE-94.EVAL-EXEC",),
        )

    def test_forged_code_execution_context_is_rejected(self) -> None:
        context = python_code_execution_context()

        with self.assertRaises(VerifierContractError):
            validate_analysis_context(
                replace(context, runtime_profile="forged-runtime-profile")
            )

    def test_input_to_eval_and_exec_each_create_code_context_findings(self) -> None:
        fixtures = {
            "eval": "def run():\n    code = input()\n    return eval(code)\n",
            "exec": "def run():\n    code = input()\n    exec(code)\n",
        }
        for sink_name, source in fixtures.items():
            with self.subTest(sink=sink_name):
                result = PythonProjectVerifier(_reviewed_config()).analyze(
                    (_module(source),)
                )
                verification = result.verification_result
                self.assertIsNotNone(verification)
                assert verification is not None
                self.assertEqual(len(verification.findings), 1)
                finding = verification.findings[0]
                self.assertEqual(finding.cwe_id, "CWE-94")
                self.assertEqual(finding.evidence.sink_target_path, (sink_name,))
                self.assertEqual(
                    finding.scope.analysis_context_kind,
                    AnalysisContextKind.PYTHON_CODE_EXECUTION.value,
                )
                self.assertIsNone(finding.scope.shell_profile)
                self.assertIs(
                    verification.rule_evaluations[0]
                    .constraint_evaluations[0]
                    .solver_result,
                    SolverResult.SAT,
                )

    def test_compile_value_flow_to_eval_and_exec_each_creates_finding(self) -> None:
        fixtures = {
            "eval": (
                "def run():\n"
                "    code = compile(input(), '<string>', 'eval')\n"
                "    return eval(code)\n"
            ),
            "exec": (
                "def run():\n"
                "    code = compile(input(), '<string>', 'exec')\n"
                "    exec(code)\n"
            ),
        }
        for sink_name, source in fixtures.items():
            with self.subTest(sink=sink_name):
                result = PythonProjectVerifier(_reviewed_config()).analyze(
                    (_module(source),)
                )
                verification = result.verification_result
                self.assertIsNotNone(verification)
                assert verification is not None
                self.assertEqual(len(verification.findings), 1)
                self.assertEqual(
                    verification.findings[0].evidence.sink_target_path,
                    (sink_name,),
                )
                self.assertIs(
                    verification.rule_evaluations[0]
                    .constraint_evaluations[0]
                    .solver_result,
                    SolverResult.SAT,
                )

    def test_literal_eval_and_unrelated_input_create_no_finding(self) -> None:
        source = (
            "def calculate():\n"
            "    value = eval('1 + 1')\n"
            "    name = input()\n"
            "    return value, name\n"
        )

        result = PythonProjectVerifier(_reviewed_config()).analyze(
            (_module(source),)
        )
        verification = result.verification_result
        self.assertIsNotNone(verification)
        assert verification is not None
        self.assertEqual(verification.findings, ())
        self.assertEqual(
            verification.rule_evaluations[0].constraint_evaluations,
            (),
        )

    def test_shadowed_source_or_sink_is_unknown_and_never_a_finding(self) -> None:
        fixtures = (
            (
                "def eval(value):\n"
                "    return value\n\n"
                "def run():\n"
                "    code = input()\n"
                "    return eval(code)\n"
            ),
            (
                "def input():\n"
                "    return '1 + 1'\n\n"
                "def run():\n"
                "    return eval(input())\n"
            ),
            (
                "from provider import *\n\n"
                "def run():\n"
                "    return eval(input())\n"
            ),
            (
                "from provider import eval\n\n"
                "def run():\n"
                "    return eval(input())\n"
            ),
            (
                "from provider import input\n\n"
                "def run():\n"
                "    return eval(input())\n"
            ),
            (
                "globals()['eval'] = provider\n\n"
                "def run():\n"
                "    return eval(input())\n"
            ),
            (
                "globals()['input'] = provider\n\n"
                "def run():\n"
                "    return eval(input())\n"
            ),
        )
        for source in fixtures:
            with self.subTest(source=source):
                result = PythonProjectVerifier(_reviewed_config()).analyze(
                    (_module(source),)
                )
                verification = result.verification_result
                self.assertIsNotNone(verification)
                assert verification is not None
                self.assertEqual(verification.findings, ())
                self.assertIs(
                    verification.rule_evaluations[0]
                    .constraint_evaluations[0]
                    .solver_result,
                    SolverResult.UNKNOWN,
                )
                self.assertTrue(result.limitations)

    def test_infeasible_code_injection_path_is_unsat_without_finding(self) -> None:
        source = (
            "def run():\n"
            "    if False:\n"
            "        code = input()\n"
            "        return eval(code)\n"
            "    return 0\n"
        )

        result = PythonProjectVerifier(_reviewed_config()).analyze(
            (_module(source),)
        )
        verification = result.verification_result
        self.assertIsNotNone(verification)
        assert verification is not None
        self.assertEqual(verification.findings, ())
        self.assertIs(
            verification.rule_evaluations[0].constraint_evaluations[0].solver_result,
            SolverResult.UNSAT,
        )

    def test_profile_mismatch_is_rejected_or_remains_nonfinding(self) -> None:
        manifest = python_cwe_94_eval_exec_manifest()
        with self.assertRaises(VerifierContractError):
            create_rule_manifest(
                definition=manifest.definition,
                pipeline_kind=manifest.pipeline_kind,
                analysis_profile_id=PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE,
                analysis_profile_version=(
                    PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE_VERSION
                ),
                release_state=manifest.release_state,
                limitations=manifest.limitations,
                evidence_references=manifest.evidence_references,
            )

        forged_definition = replace(
            manifest.definition,
            analysis_profile_id=PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE,
            analysis_profile_version=PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE_VERSION,
        )
        forged_manifest = create_rule_manifest(
            definition=forged_definition,
            pipeline_kind=manifest.pipeline_kind,
            analysis_profile_id=forged_definition.analysis_profile_id,
            analysis_profile_version=forged_definition.analysis_profile_version,
            release_state=manifest.release_state,
            limitations=manifest.limitations,
            evidence_references=manifest.evidence_references,
        )
        config = build_python_project_verification_config_from_rule_registry(
            create_rule_registry((forged_manifest,)),
            (_REFERENCE,),
            ShellProfile.POSIX_SH,
            ProcessPlatformProfile.POSIX,
            True,
        )
        with self.assertRaises(VerifierContractError):
            PythonProjectVerifier(config).analyze(
                (_module("def run():\n    code = input()\n    return eval(code)\n"),)
            )

    def test_full_result_is_deterministic(self) -> None:
        modules = (_module("def run():\n    code = input()\n    exec(code)\n"),)

        first = PythonProjectVerifier(_reviewed_config()).analyze(modules)
        second = PythonProjectVerifier(_reviewed_config()).analyze(modules)

        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
