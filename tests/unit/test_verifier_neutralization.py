"""Closure tests for context-bound Python neutralization semantics."""

import dataclasses
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import cast
from unittest.mock import patch

from tree_sitter import Node, Tree, TreeCursor

from core_engine.exceptions import VerifierContractError, VerifierError
from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    SourceSpan,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot, validate_file
from core_engine.verifiers import (
    ModuleCFG,
    ModuleDataFlow,
    ModuleTaint,
    NeutralizationAnalyzerPlugin,
    NeutralizationEvaluation,
    NeutralizationOutcome,
    ShellProfile,
    TaintRuleDefinition,
    TaintRuleResult,
    analyze_candidate_neutralization,
    analyze_module_taint,
    build_module_cfg,
    build_module_data_flow,
    command_execution_context_for_shell_profile,
    command_execution_context_sha256,
    evaluate_taint_rule,
    validate_command_execution_context,
    validate_neutralization_evaluation,
)
from core_engine.verifiers.languages.python import (
    PythonCFGBuilderPlugin,
    PythonDataFlowBuilderPlugin,
    PythonNeutralizationAnalyzerPlugin,
    PythonTaintAnalyzerPlugin,
)
from core_engine.verifiers.rules.languages.python import (
    python_cwe_78_os_system_rule,
)


class CandidateNeutralizationTests(unittest.TestCase):
    def test_raw_os_system_input_has_no_recognized_neutralization(self) -> None:
        evaluation = self._evaluate(
            "def run():\n    os.system(input())\n",
            ShellProfile.POSIX_SH,
        )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.NOT_PRESENT)
        self.assertEqual((), evaluation.evidence)
        self.assertEqual(
            ("no_recognized_neutralization",),
            evaluation.reason_codes,
        )

    def test_posix_fixed_command_and_direct_shlex_quote_is_effective(self) -> None:
        evaluation = self._evaluate(
            'import shlex\n\ndef run():\n    os.system("/bin/ls -l " + shlex.quote(input()))\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(
            evaluation.outcome,
            NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT,
        )
        self.assertEqual(1, len(evaluation.evidence))
        self.assertEqual(("shlex", "quote"), evaluation.evidence[0].target_path)
        self.assertIn(
            "all_tracked_taint_posix_quoted_after_reviewed_command",
            evaluation.reason_codes,
        )
        self.assertFalse(hasattr(evaluation, "finding"))
        self.assertFalse(hasattr(evaluation, "security_verdict"))

    def test_assigned_source_and_quote_preserve_provenance(self) -> None:
        evaluation = self._evaluate(
            "import shlex\n\n"
            "def run():\n"
            "    value = input()\n"
            "    safe = shlex.quote(value)\n"
            '    os.system("/bin/ls -l " + safe)\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(
            evaluation.outcome,
            NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT,
        )
        self.assertIn(
            evaluation.evidence[0].protected_source_spans[0],
            evaluation.evidence[0].protected_source_spans,
        )
        self.assertLess(
            evaluation.evidence[0].protected_source_spans[0].start_byte,
            evaluation.evidence[0].span.start_byte,
        )

    def test_windows_shlex_quote_is_unknown_not_effective_or_ineffective(self) -> None:
        evaluation = self._evaluate(
            'import shlex\n\ndef run():\n    os.system("echo " + shlex.quote(input()))\n',
            ShellProfile.WINDOWS_CMD,
        )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertEqual(
            ("shlex_quote_not_guaranteed_for_non_posix_shell",),
            evaluation.reason_codes,
        )

    def test_quoted_input_as_executable_has_unknown_selection_policy(self) -> None:
        evaluation = self._evaluate(
            "import shlex\n\ndef run():\n    os.system(shlex.quote(input()))\n",
            ShellProfile.POSIX_SH,
        )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertEqual(
            ("command_selection_policy_not_established",),
            evaluation.reason_codes,
        )

    def test_complex_static_shell_prefix_is_unknown(self) -> None:
        evaluation = self._evaluate(
            'import shlex\n\ndef run():\n    os.system("echo | " + shlex.quote(input()))\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertEqual(
            ("fixed_command_prefix_not_supported",),
            evaluation.reason_codes,
        )

    def test_unreviewed_fixed_command_template_is_unknown(self) -> None:
        evaluation = self._evaluate(
            "import shlex\n\n"
            "def run():\n"
            '    os.system("echo --name=" + shlex.quote(input()))\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertEqual(
            ("fixed_command_template_not_reviewed",),
            evaluation.reason_codes,
        )

    def test_mixed_quoted_and_raw_taint_is_ineffective(self) -> None:
        evaluations = self._evaluate_all(
            "import shlex\n\n"
            "def run():\n"
            '    os.system("echo " + shlex.quote(input()) + input())\n',
            ShellProfile.POSIX_SH,
        )

        self.assertEqual(2, len(evaluations))
        self.assertTrue(
            all(
                value.outcome is NeutralizationOutcome.INEFFECTIVE_FOR_CONTEXT
                for value in evaluations
            )
        )
        self.assertTrue(
            all(
                "tainted_fragment_remains_unneutralized" in value.reason_codes
                for value in evaluations
            )
        )

    def test_multiple_quoted_taint_fragments_are_unknown(self) -> None:
        evaluations = self._evaluate_all(
            "import shlex\n\n"
            "def run():\n"
            '    os.system("echo " + shlex.quote(input()) + " " + shlex.quote(input()))\n',
            ShellProfile.POSIX_SH,
        )

        self.assertEqual(2, len(evaluations))
        self.assertTrue(
            all(value.outcome is NeutralizationOutcome.UNKNOWN for value in evaluations)
        )
        self.assertTrue(
            all(
                "multiple_quoted_taint_fragments_not_supported" in value.reason_codes
                for value in evaluations
            )
        )

    def test_shell_syntax_after_quoted_value_is_unknown(self) -> None:
        evaluation = self._evaluate(
            "import shlex\n\n"
            "def run():\n"
            '    os.system("/bin/ls -l " + shlex.quote(input()) + " | logger")\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertIn(
            "static_command_suffix_not_supported",
            evaluation.reason_codes,
        )

    def test_a_plain_f_string_command_is_read_as_concatenation(self) -> None:
        """`f"echo {x}"` and `"echo " + x` describe the same command.

        The second was already understood; the first reached
        `ast.literal_eval`, which cannot evaluate an f-string, so the whole
        candidate went UNKNOWN. Every OWASP command-injection sample builds
        its command this way.
        """

        evaluation = self._evaluate(
            'def run():\n    os.system(f"echo {input()}")\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.NOT_PRESENT)

    def test_a_quoted_value_inside_an_f_string_is_recognised(self) -> None:
        evaluation = self._evaluate(
            "import shlex\n\n"
            'def run():\n    os.system(f"/bin/ls -l {shlex.quote(input())}")\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(
            evaluation.outcome, NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT
        )

    def test_f_strings_needing_decode_rules_are_still_unknown(self) -> None:
        """Narrow on purpose: this text is matched against command templates.

        A conversion, a format specifier, a raw prefix or a doubled brace all
        mean the rendered text is not the bytes between the delimiters. Rather
        than reimplement Python's rules for each, they are refused and stay
        exactly where they were.
        """

        for label, body in (
            ("conversion", 'os.system(f"echo {input()!r}")'),
            ("format_spec", 'os.system(f"echo {input():>3}")'),
            ("raw_prefix", 'os.system(rf"echo\\t {input()}")'),
            ("doubled_brace", 'os.system(f"echo {{literal}} {input()}")'),
        ):
            with self.subTest(case=label):
                evaluation = self._evaluate(
                    f"def run():\n    {body}\n", ShellProfile.POSIX_SH
                )
                self.assertIs(evaluation.outcome, NeutralizationOutcome.UNKNOWN)

    def test_result_is_deterministic_immutable_and_native_free(self) -> None:
        source = 'import shlex\n\ndef run():\n    os.system("/bin/ls -l " + shlex.quote(input()))\n'
        first = self._evaluate(source, ShellProfile.POSIX_SH)
        second = self._evaluate(source, ShellProfile.POSIX_SH)

        self.assertEqual(first, second)
        self.assertFalse(self._contains_native_object(first))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            first.evaluation_id = "changed"  # type: ignore[misc]

    def test_noncanonical_context_is_rejected_before_language_analysis(self) -> None:
        values = self._build(
            "def run():\n    os.system(input())\n",
        )
        context = command_execution_context_for_shell_profile(ShellProfile.POSIX_SH)
        forged = replace(context, context_id="forged")

        with self.assertRaises(VerifierContractError):
            analyze_candidate_neutralization(
                *values,
                values[6].candidates[0],
                forged,
                LanguageId.PYTHON,
                PythonNeutralizationAnalyzerPlugin(),
            )

    def test_unimported_shlex_shape_is_unknown(self) -> None:
        evaluation = self._evaluate(
            'def run():\n    os.system("echo " + shlex.quote(input()))\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertIn(
            "shlex_quote_static_identity_not_established",
            evaluation.reason_codes,
        )

    def test_rebound_shlex_name_is_unknown(self) -> None:
        evaluation = self._evaluate(
            "import shlex\n\n"
            "def run():\n"
            "    shlex = provider()\n"
            '    os.system("/bin/ls -l " + shlex.quote(input()))\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertIn(
            "shlex_quote_static_identity_not_established",
            evaluation.reason_codes,
        )

    def test_conflicting_imported_shlex_name_is_unknown(self) -> None:
        evaluation = self._evaluate(
            "import shlex\n"
            "from provider import lexer as shlex\n\n"
            "def run():\n"
            '    os.system("/bin/ls -l " + shlex.quote(input()))\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertIn(
            "shlex_quote_static_identity_not_established",
            evaluation.reason_codes,
        )

    def test_dynamic_namespace_blocks_all_static_call_identities(self) -> None:
        evaluation = self._evaluate(
            "import shlex\n\n"
            'globals()["shlex"] = provider()\n\n'
            "def run():\n"
            '    os.system("/bin/ls -l " + shlex.quote(input()))\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertEqual(
            set(evaluation.reason_codes),
            {
                "builtin_source_identity_not_proven",
                "os_system_sink_identity_not_proven",
            },
        )

    def test_function_local_canonical_shlex_import_is_supported(self) -> None:
        evaluation = self._evaluate(
            "def run():\n"
            "    import shlex\n"
            '    os.system("/bin/ls -l " + shlex.quote(input()))\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(
            evaluation.outcome,
            NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT,
        )

    def test_shlex_import_alias_is_unknown_in_first_profile(self) -> None:
        evaluation = self._evaluate(
            "import shlex as shell_lexer\n\n"
            "def run():\n"
            '    os.system("echo " + shell_lexer.quote(input()))\n',
            ShellProfile.POSIX_SH,
        )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertIn(
            "command_value_transform_not_supported",
            evaluation.reason_codes,
        )

    def test_module_uncertainty_makes_candidate_neutralization_unknown(self) -> None:
        """A `del` in another function is still a claim about values."""

        evaluation = self._evaluate(
            "def run():\n"
            "    os.system(input())\n\n"
            "def other():\n"
            "    value = 1\n"
            "    del value\n",
            ShellProfile.POSIX_SH,
        )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertIn("upstream_rule_result_partial", evaluation.reason_codes)

    def test_another_function_being_dynamic_does_not_refuse_this_one(self) -> None:
        """One `eval` in a module used to silence every finding in it."""

        evaluation = self._evaluate(
            "def run():\n"
            "    os.system(input())\n\n"
            "def dynamic():\n"
            '    exec("value = 1")\n',
            ShellProfile.POSIX_SH,
        )

        self.assertNotIn("upstream_rule_result_partial", evaluation.reason_codes)

    def test_expression_budget_returns_unknown_without_partial_facts(self) -> None:
        with patch(
            "core_engine.verifiers.languages.python."
            "python_command_expression_analyzer."
            "MAX_NEUTRALIZATION_EXPRESSION_NODES",
            0,
        ):
            evaluation = self._evaluate(
                "def run():\n    os.system(input())\n",
                ShellProfile.POSIX_SH,
            )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertEqual((), evaluation.evidence)
        self.assertIn(
            "neutralization_expression_budget_exceeded",
            evaluation.reason_codes,
        )

    def test_function_syntax_index_budget_returns_unknown(self) -> None:
        with patch(
            "core_engine.verifiers.languages.python."
            "python_command_expression_analyzer."
            "MAX_NEUTRALIZATION_FUNCTION_SYNTAX_NODES",
            0,
        ):
            evaluation = self._evaluate(
                "def run():\n    os.system(input())\n",
                ShellProfile.POSIX_SH,
            )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertEqual((), evaluation.evidence)
        self.assertIn(
            "neutralization_function_syntax_budget_exceeded",
            evaluation.reason_codes,
        )

    def test_evidence_budget_returns_unknown_without_partial_evidence(self) -> None:
        with patch(
            "core_engine.verifiers.languages.python."
            "build_python_candidate_neutralization."
            "MAX_NEUTRALIZATION_EVIDENCE",
            0,
        ):
            evaluation = self._evaluate(
                "import shlex\n\n"
                "def run():\n"
                '    os.system("echo " + shlex.quote(input()))\n',
                ShellProfile.POSIX_SH,
            )

        self.assertIs(evaluation.outcome, NeutralizationOutcome.UNKNOWN)
        self.assertEqual((), evaluation.evidence)
        self.assertIn(
            "neutralization_evidence_budget_exceeded",
            evaluation.reason_codes,
        )

    def test_context_identity_is_canonical_deterministic_and_host_independent(
        self,
    ) -> None:
        posix = command_execution_context_for_shell_profile(ShellProfile.POSIX_SH)
        windows = command_execution_context_for_shell_profile(ShellProfile.WINDOWS_CMD)

        self.assertEqual(
            command_execution_context_sha256(posix),
            command_execution_context_sha256(posix),
        )
        self.assertNotEqual(
            command_execution_context_sha256(posix),
            command_execution_context_sha256(windows),
        )
        self.assertIs(posix.shell_profile, ShellProfile.POSIX_SH)

    def test_malformed_context_profile_is_rejected(self) -> None:
        context = command_execution_context_for_shell_profile(ShellProfile.POSIX_SH)
        forged = replace(
            context,
            shell_profile=cast(ShellProfile, "forged"),
        )

        with self.assertRaises(VerifierContractError):
            validate_command_execution_context(forged)

    def test_forged_windows_effective_outcome_is_rejected(self) -> None:
        values = self._build(
            'import shlex\n\ndef run():\n    os.system("/bin/ls -l " + shlex.quote(input()))\n'
        )
        candidate = values[6].candidates[0]
        context = command_execution_context_for_shell_profile(ShellProfile.WINDOWS_CMD)
        evaluation = analyze_candidate_neutralization(
            *values,
            candidate,
            context,
            LanguageId.PYTHON,
            PythonNeutralizationAnalyzerPlugin(),
        )
        forged = replace(
            evaluation,
            outcome=NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT,
        )

        with self.assertRaises(VerifierContractError):
            validate_neutralization_evaluation(
                forged,
                values[1],
                values[2],
                values[3],
                values[4],
                values[5],
                values[6],
                candidate,
                context,
            )

    def test_forged_mechanism_span_is_rejected_against_parser_ir(self) -> None:
        values = self._build(
            'import shlex\n\ndef run():\n    os.system("/bin/ls -l " + shlex.quote(input()))\n'
        )
        candidate = values[6].candidates[0]
        context = command_execution_context_for_shell_profile(ShellProfile.POSIX_SH)
        evaluation = analyze_candidate_neutralization(
            *values,
            candidate,
            context,
            LanguageId.PYTHON,
            PythonNeutralizationAnalyzerPlugin(),
        )
        forged_evidence = replace(
            evaluation.evidence[0],
            span=candidate.sink_span,
        )

        with self.assertRaises(VerifierContractError):
            validate_neutralization_evaluation(
                replace(evaluation, evidence=(forged_evidence,)),
                values[1],
                values[2],
                values[3],
                values[4],
                values[5],
                values[6],
                candidate,
                context,
            )

    def test_unhashable_malformed_evidence_fails_with_typed_error(self) -> None:
        values = self._build(
            'import shlex\n\ndef run():\n    os.system("/bin/ls -l " + shlex.quote(input()))\n'
        )
        candidate = values[6].candidates[0]
        context = command_execution_context_for_shell_profile(ShellProfile.POSIX_SH)
        evaluation = analyze_candidate_neutralization(
            *values,
            candidate,
            context,
            LanguageId.PYTHON,
            PythonNeutralizationAnalyzerPlugin(),
        )
        malformed = replace(
            evaluation.evidence[0],
            protected_source_spans=cast(tuple[SourceSpan, ...], []),
        )

        with self.assertRaises(VerifierContractError):
            validate_neutralization_evaluation(
                replace(evaluation, evidence=(malformed,)),
                values[1],
                values[2],
                values[3],
                values[4],
                values[5],
                values[6],
                candidate,
                context,
            )

    def test_unexpected_plugin_failure_becomes_typed_verifier_error(self) -> None:
        values = self._build("def run():\n    os.system(input())\n")
        candidate = values[6].candidates[0]
        context = command_execution_context_for_shell_profile(ShellProfile.POSIX_SH)

        class ExplodingPlugin:
            language_id = LanguageId.PYTHON

            def analyze_neutralization(self, *args: object) -> object:
                raise RuntimeError("boom")

        with self.assertRaises(VerifierError):
            analyze_candidate_neutralization(
                *values,
                candidate,
                context,
                LanguageId.PYTHON,
                cast(NeutralizationAnalyzerPlugin, ExplodingPlugin()),
            )

    def _evaluate(
        self,
        source: str,
        shell_profile: ShellProfile,
    ) -> NeutralizationEvaluation:
        evaluations = self._evaluate_all(source, shell_profile)
        self.assertTrue(evaluations)
        return evaluations[0]

    def _evaluate_all(
        self,
        source: str,
        shell_profile: ShellProfile,
    ) -> tuple[NeutralizationEvaluation, ...]:
        values = self._build(source)
        context = command_execution_context_for_shell_profile(shell_profile)
        return tuple(
            analyze_candidate_neutralization(
                *values,
                candidate,
                context,
                LanguageId.PYTHON,
                PythonNeutralizationAnalyzerPlugin(),
            )
            for candidate in values[6].candidates
        )

    def _build(
        self,
        source: str,
    ) -> tuple[
        FileSnapshot,
        ProjectModule,
        ModuleCFG,
        ModuleDataFlow,
        ModuleTaint,
        TaintRuleDefinition,
        TaintRuleResult,
    ]:
        source = "import os\n" + source
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name, "sample.py")
        path.write_text(source, encoding="utf-8")
        snapshot = validate_file(path, directory.name)
        registry = create_language_registry((PythonLanguagePlugin(),))
        module = create_project_module(
            snapshot,
            "sample.py",
            LanguageId.PYTHON,
            registry,
        )
        graph = build_module_cfg(
            snapshot,
            module,
            LanguageId.PYTHON,
            PythonCFGBuilderPlugin(),
        )
        data_flow = build_module_data_flow(
            snapshot,
            module,
            graph,
            LanguageId.PYTHON,
            PythonDataFlowBuilderPlugin(),
        )
        rule = python_cwe_78_os_system_rule()
        module_taint = analyze_module_taint(
            snapshot,
            module,
            graph,
            data_flow,
            LanguageId.PYTHON,
            rule.taint_policy,
            PythonTaintAnalyzerPlugin(),
        )
        rule_result = evaluate_taint_rule(module_taint, rule)
        self.assertTrue(rule_result.candidates)
        return (
            snapshot,
            module,
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
        )

    def _contains_native_object(self, value: object) -> bool:
        if isinstance(value, (Node, Tree, TreeCursor)):
            return True
        if dataclasses.is_dataclass(value):
            return any(
                self._contains_native_object(getattr(value, field.name))
                for field in dataclasses.fields(value)
            )
        if isinstance(value, tuple):
            return any(
                self._contains_native_object(item)
                for item in cast(tuple[object, ...], value)
            )
        return False


if __name__ == "__main__":
    unittest.main()
