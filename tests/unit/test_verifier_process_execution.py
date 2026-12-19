"""Milestone 12 closure tests for subprocess execution-context separation."""

import dataclasses
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import cast
from unittest.mock import patch

from tree_sitter import Node, Tree, TreeCursor

from core_engine.exceptions import (
    VerifierContractError,
    VerifierError,
    VerifierResourceLimitError,
)
from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot, validate_file
from core_engine.verifiers import (
    ModuleCFG,
    ModuleDataFlow,
    ModuleProcessExecution,
    ModuleTaint,
    ProcessArgumentsShape,
    ProcessControlKind,
    ProcessExecutableResolution,
    ProcessExecutableSource,
    ProcessExecutionCompleteness,
    ProcessPlatformProfile,
    ProcessShellMode,
    TaintPolicy,
    analyze_module_process_execution,
    analyze_module_taint,
    build_module_cfg,
    build_module_data_flow,
    process_execution_context_for_platform_profile,
    process_execution_context_sha256,
    validate_module_process_execution,
)
from core_engine.verifiers.languages.python import (
    PythonCFGBuilderPlugin,
    PythonDataFlowBuilderPlugin,
    PythonProcessExecutionAnalyzerPlugin,
    PythonTaintAnalyzerPlugin,
    python_subprocess_input_policy,
)


class ProcessExecutionSeparationTests(unittest.TestCase):
    def test_shell_true_text_is_shell_command_control(self) -> None:
        result = self._result(
            "import subprocess\ndef run():\n    subprocess.run(input(), shell=True)\n"
        )
        invocation = result.invocations[0]

        self.assertEqual((ProcessControlKind.SHELL_COMMAND,), invocation.control_kinds)
        self.assertIs(invocation.shell_mode, ProcessShellMode.ENABLED)
        self.assertIs(invocation.arguments_shape, ProcessArgumentsShape.TEXT)
        self.assertIs(
            invocation.executable_source,
            ProcessExecutableSource.IMPLICIT_SHELL,
        )
        self.assertIs(
            invocation.executable_resolution,
            ProcessExecutableResolution.IMPLICIT_SHELL,
        )

    def test_explicit_sh_c_is_shell_control_even_with_shell_false(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            '    subprocess.run(["sh", "-c", input()], shell=False)\n'
        )
        invocation = result.invocations[0]

        self.assertEqual((ProcessControlKind.SHELL_COMMAND,), invocation.control_kinds)
        self.assertIs(invocation.shell_mode, ProcessShellMode.DISABLED)
        self.assertEqual(2, invocation.evidence[0].argv_index)
        self.assertIn("explicit_shell_command_control", invocation.reason_codes)

    def test_assigned_args_zero_is_executable_selection(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            "    program = input()\n"
            '    subprocess.run([program, "--version"])\n'
        )
        invocation = result.invocations[0]

        self.assertEqual(
            (ProcessControlKind.EXECUTABLE_SELECTION,),
            invocation.control_kinds,
        )
        self.assertEqual(0, invocation.evidence[0].argv_index)
        self.assertIs(
            invocation.executable_resolution,
            ProcessExecutableResolution.TAINTED,
        )

    def test_fixed_executable_and_assigned_argv_is_argument_control(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            "    value = input()\n"
            '    subprocess.run(["/usr/bin/tool", value], shell=False)\n'
        )
        invocation = result.invocations[0]

        self.assertEqual((ProcessControlKind.ARGUMENT,), invocation.control_kinds)
        self.assertEqual(1, invocation.evidence[0].argv_index)
        self.assertIs(
            invocation.executable_resolution,
            ProcessExecutableResolution.ABSOLUTE_LITERAL,
        )
        self.assertIn(
            "target_program_semantics_not_modeled",
            invocation.reason_codes,
        )
        self.assertNotIn("safe", invocation.reason_codes)

    def test_executable_keyword_overrides_args_zero_selection(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            "    display_name = input()\n"
            "    actual_program = input()\n"
            "    subprocess.Popen(\n"
            '        [display_name, "--version"], executable=actual_program\n'
            "    )\n"
        )
        invocation = result.invocations[0]

        self.assertEqual(
            (ProcessControlKind.ARGUMENT, ProcessControlKind.EXECUTABLE_SELECTION),
            invocation.control_kinds,
        )
        self.assertIs(
            invocation.executable_source,
            ProcessExecutableSource.EXECUTABLE_KEYWORD,
        )
        self.assertEqual({None, 0}, {value.argv_index for value in invocation.evidence})

    def test_omitted_shell_is_explicitly_classified_as_disabled(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            '    subprocess.check_call(["/usr/bin/tool", input()])\n'
        )

        self.assertIs(result.invocations[0].shell_mode, ProcessShellMode.DISABLED)
        self.assertEqual(
            (ProcessControlKind.ARGUMENT,), result.invocations[0].control_kinds
        )

    def test_dynamic_shell_is_unknown_not_false(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            "    enabled = input()\n"
            '    subprocess.run(["/usr/bin/tool"], shell=enabled)\n'
        )
        invocation = result.invocations[0]

        self.assertIs(invocation.shell_mode, ProcessShellMode.UNKNOWN)
        self.assertEqual((ProcessControlKind.UNKNOWN,), invocation.control_kinds)
        self.assertIs(
            invocation.completeness,
            ProcessExecutionCompleteness.PARTIAL,
        )

    def test_dynamic_kwargs_force_unknown_context(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run(options):\n"
            '    subprocess.run(["/usr/bin/tool", input()], **options)\n'
        )
        invocation = result.invocations[0]

        self.assertIs(invocation.shell_mode, ProcessShellMode.UNKNOWN)
        self.assertEqual((ProcessControlKind.UNKNOWN,), invocation.control_kinds)
        self.assertIn("dynamic_call_arguments_not_supported", invocation.reason_codes)

    def test_shell_true_sequence_is_unknown_in_first_profile(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            '    subprocess.run(["echo", input()], shell=True)\n'
        )
        invocation = result.invocations[0]

        self.assertEqual((ProcessControlKind.UNKNOWN,), invocation.control_kinds)
        self.assertIn(
            "shell_true_sequence_semantics_not_supported",
            invocation.reason_codes,
        )

    def test_windows_batch_argument_is_unknown(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            '    subprocess.run(["tool.cmd", input()], shell=False)\n',
            ProcessPlatformProfile.WINDOWS,
        )
        invocation = result.invocations[0]

        self.assertEqual((ProcessControlKind.UNKNOWN,), invocation.control_kinds)
        self.assertIn(
            "windows_batch_shell_dispatch_not_modeled",
            invocation.reason_codes,
        )

    def test_explicit_windows_cmd_is_shell_control_with_shell_false(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            '    subprocess.run(["cmd.exe", "/c", input()], shell=False)\n',
            ProcessPlatformProfile.WINDOWS,
        )

        self.assertEqual(
            (ProcessControlKind.SHELL_COMMAND,),
            result.invocations[0].control_kinds,
        )
        self.assertEqual(2, result.invocations[0].evidence[0].argv_index)

    def test_windows_regular_sequence_preserves_argument_separation(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            '    subprocess.run([r"C:\\Tools\\tool.exe", input()])\n',
            ProcessPlatformProfile.WINDOWS,
        )
        invocation = result.invocations[0]

        self.assertEqual((ProcessControlKind.ARGUMENT,), invocation.control_kinds)
        self.assertIs(
            invocation.executable_resolution,
            ProcessExecutableResolution.ABSOLUTE_LITERAL,
        )

    def test_posix_text_shell_false_is_program_selection(self) -> None:
        result = self._result(
            "import subprocess\ndef run():\n    subprocess.run(input(), shell=False)\n"
        )

        self.assertEqual(
            (ProcessControlKind.EXECUTABLE_SELECTION,),
            result.invocations[0].control_kinds,
        )

    def test_relative_executable_is_not_mislabeled_as_path_search(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            '    subprocess.run(["./tool", input()], shell=False)\n'
        )

        self.assertIs(
            result.invocations[0].executable_resolution,
            ProcessExecutableResolution.RELATIVE_LITERAL,
        )
        self.assertIn(
            "executable_uses_relative_path",
            result.invocations[0].reason_codes,
        )

    def test_windows_text_shell_false_remains_unknown(self) -> None:
        result = self._result(
            "import subprocess\ndef run():\n    subprocess.run(input(), shell=False)\n",
            ProcessPlatformProfile.WINDOWS,
        )

        self.assertEqual(
            (ProcessControlKind.UNKNOWN,), result.invocations[0].control_kinds
        )
        self.assertIn(
            "text_args_platform_semantics_not_modeled",
            result.invocations[0].reason_codes,
        )

    def test_windows_shell_true_executable_override_remains_unknown(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            "    subprocess.run('dir', shell=True, executable=input())\n",
            ProcessPlatformProfile.WINDOWS,
        )

        self.assertEqual(
            (ProcessControlKind.UNKNOWN,),
            result.invocations[0].control_kinds,
        )
        self.assertIn(
            "windows_shell_executable_override_not_modeled",
            result.invocations[0].reason_codes,
        )

    def test_rebound_subprocess_identity_is_unknown(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            "    subprocess = provider()\n"
            "    subprocess.run(input(), shell=True)\n"
        )
        invocation = result.invocations[0]

        self.assertEqual((ProcessControlKind.UNKNOWN,), invocation.control_kinds)
        self.assertIn(
            "subprocess_static_identity_not_established",
            invocation.reason_codes,
        )

    def test_enclosing_subprocess_binding_is_not_mistaken_for_stdlib(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def outer(subprocess):\n"
            "    def inner():\n"
            "        subprocess.run(input(), shell=True)\n"
            "    return inner\n"
        )
        invocation = result.invocations[0]

        self.assertEqual((ProcessControlKind.UNKNOWN,), invocation.control_kinds)
        self.assertIn(
            "subprocess_static_identity_not_established",
            invocation.reason_codes,
        )

    def test_unimported_subprocess_shape_is_unknown(self) -> None:
        result = self._result("def run():\n    subprocess.run(input(), shell=True)\n")

        self.assertEqual(
            (ProcessControlKind.UNKNOWN,), result.invocations[0].control_kinds
        )

    def test_noncanonical_import_alias_is_outside_profile_and_explicitly_limited(
        self,
    ) -> None:
        result = self._result(
            "import subprocess as sp\ndef run():\n    sp.run(input(), shell=True)\n"
        )

        self.assertEqual((), result.invocations)
        self.assertIn(
            "canonical_subprocess_module_identity_only",
            result.limitations,
        )
        self.assertIs(result.completeness, ProcessExecutionCompleteness.COMPLETE)

    def test_all_reviewed_entry_points_are_covered(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            '    subprocess.run(["/bin/echo"])\n'
            '    subprocess.Popen(["/bin/echo"])\n'
            '    subprocess.call(["/bin/echo"])\n'
            '    subprocess.check_call(["/bin/echo"])\n'
            '    subprocess.check_output(["/bin/echo"])\n'
        )

        self.assertEqual(5, len(result.invocations))
        self.assertTrue(all(not value.evidence for value in result.invocations))
        self.assertIs(result.completeness, ProcessExecutionCompleteness.COMPLETE)

    def test_args_keyword_is_supported_without_changing_argv_role(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            '    subprocess.run(args=["/usr/bin/tool", input()], shell=False)\n'
        )

        self.assertEqual(
            (ProcessControlKind.ARGUMENT,), result.invocations[0].control_kinds
        )
        self.assertEqual(1, result.invocations[0].evidence[0].argv_index)

    def test_repeated_same_taint_position_is_unknown_not_guessed(self) -> None:
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            "    value = input()\n"
            "    subprocess.run([value, value], shell=False)\n"
        )

        self.assertEqual(
            (ProcessControlKind.UNKNOWN,), result.invocations[0].control_kinds
        )
        self.assertIn(
            "sequence_taint_position_not_unique",
            result.invocations[0].reason_codes,
        )

    def test_result_is_deterministic_immutable_and_native_free(self) -> None:
        source = (
            "import subprocess\n"
            "def run():\n"
            '    subprocess.run(["/usr/bin/tool", input()])\n'
        )
        values = self._build(source)
        context = process_execution_context_for_platform_profile(
            ProcessPlatformProfile.POSIX
        )
        first = analyze_module_process_execution(
            *values,
            context,
            LanguageId.PYTHON,
            PythonProcessExecutionAnalyzerPlugin(),
        )
        second = analyze_module_process_execution(
            *values,
            context,
            LanguageId.PYTHON,
            PythonProcessExecutionAnalyzerPlugin(),
        )

        self.assertEqual(first, second)
        self.assertFalse(self._contains_native_object(first))
        self.assertFalse(hasattr(first, "security_verdict"))
        self.assertFalse(hasattr(first.invocations[0], "safe"))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            first.result_id = "changed"  # type: ignore[misc]

    def test_context_identity_is_canonical_and_host_independent(self) -> None:
        posix = process_execution_context_for_platform_profile(
            ProcessPlatformProfile.POSIX
        )
        windows = process_execution_context_for_platform_profile(
            ProcessPlatformProfile.WINDOWS
        )

        self.assertEqual(
            process_execution_context_sha256(posix),
            process_execution_context_sha256(posix),
        )
        self.assertNotEqual(
            process_execution_context_sha256(posix),
            process_execution_context_sha256(windows),
        )

    def test_forged_context_is_rejected_before_plugin_execution(self) -> None:
        values = self._build(
            "import subprocess\ndef run():\n    subprocess.run(input(), shell=True)\n"
        )
        context = process_execution_context_for_platform_profile(
            ProcessPlatformProfile.POSIX
        )
        forged = replace(context, context_id="forged")

        with self.assertRaises(VerifierContractError):
            analyze_module_process_execution(
                *values,
                forged,
                LanguageId.PYTHON,
                PythonProcessExecutionAnalyzerPlugin(),
            )

    def test_forged_evidence_role_is_rejected(self) -> None:
        values = self._build(
            "import subprocess\n"
            "def run():\n"
            '    subprocess.run(["/usr/bin/tool", input()])\n'
        )
        context = process_execution_context_for_platform_profile(
            ProcessPlatformProfile.POSIX
        )
        result = analyze_module_process_execution(
            *values,
            context,
            LanguageId.PYTHON,
            PythonProcessExecutionAnalyzerPlugin(),
        )
        forged_evidence = replace(
            result.invocations[0].evidence[0],
            control_kind=ProcessControlKind.SHELL_COMMAND,
        )
        forged_invocation = replace(
            result.invocations[0],
            evidence=(forged_evidence,),
        )
        forged = replace(result, invocations=(forged_invocation,))

        with self.assertRaises(VerifierContractError):
            validate_module_process_execution(
                forged,
                values[1],
                values[2],
                values[3],
                values[4],
                values[5],
                context,
            )

    def test_wrong_policy_is_rejected_by_python_profile(self) -> None:
        values = self._build(
            "import subprocess\ndef run():\n    subprocess.run(input(), shell=True)\n"
        )
        wrong_policy = replace(values[5], policy_id="different.policy")
        wrong_taint = analyze_module_taint(
            values[0],
            values[1],
            values[2],
            values[3],
            LanguageId.PYTHON,
            wrong_policy,
            PythonTaintAnalyzerPlugin(),
        )

        with self.assertRaises(VerifierContractError):
            analyze_module_process_execution(
                values[0],
                values[1],
                values[2],
                values[3],
                wrong_taint,
                wrong_policy,
                process_execution_context_for_platform_profile(
                    ProcessPlatformProfile.POSIX
                ),
                LanguageId.PYTHON,
                PythonProcessExecutionAnalyzerPlugin(),
            )

    def test_unexpected_plugin_failure_becomes_typed_verifier_error(self) -> None:
        values = self._build(
            "import subprocess\ndef run():\n    subprocess.run(input(), shell=True)\n"
        )

        class ExplodingPlugin:
            language_id = LanguageId.PYTHON

            def analyze_process_execution(self, *args: object) -> object:
                raise RuntimeError("boom")

        with self.assertRaises(VerifierError):
            analyze_module_process_execution(
                *values,
                process_execution_context_for_platform_profile(
                    ProcessPlatformProfile.POSIX
                ),
                LanguageId.PYTHON,
                cast(PythonProcessExecutionAnalyzerPlugin, ExplodingPlugin()),
            )

    def test_syntax_budget_fails_with_typed_resource_error(self) -> None:
        with (
            self.assertRaises(VerifierResourceLimitError),
            patch(
                "core_engine.verifiers.languages.python."
                "python_process_execution_analyzer."
                "MAX_PROCESS_SYNTAX_NODES_PER_FUNCTION",
                0,
            ),
        ):
            self._result(
                "import subprocess\n"
                "def run():\n"
                "    subprocess.run(input(), shell=True)\n"
            )

    def test_upstream_taint_uncertainty_is_preserved_as_partial(self) -> None:
        # `else` is deliberate. try/except is modeled by the CFG now, so
        # this needs a clause that still is not, or it stops testing that
        # upstream partiality propagates and starts testing `try` itself.
        result = self._result(
            "import subprocess\n"
            "def run():\n"
            "    try:\n"
            "        value = input()\n"
            "    except Exception:\n"
            '        value = "fixed"\n'
            "    else:\n"
            "        pass\n"
            "    subprocess.run(value, shell=True)\n"
        )

        self.assertIs(result.completeness, ProcessExecutionCompleteness.PARTIAL)
        self.assertTrue(result.uncertainties)
        self.assertEqual((), result.invocations[0].evidence)

    def test_empty_selected_surface_is_complete_and_deterministic(self) -> None:
        result = self._result("def run():\n    print('hello')\n")

        self.assertEqual((), result.invocations)
        self.assertEqual((), result.uncertainties)
        self.assertIs(result.completeness, ProcessExecutionCompleteness.COMPLETE)

    def _result(
        self,
        source: str,
        profile: ProcessPlatformProfile = ProcessPlatformProfile.POSIX,
    ) -> ModuleProcessExecution:
        values = self._build(source)
        return analyze_module_process_execution(
            *values,
            process_execution_context_for_platform_profile(profile),
            LanguageId.PYTHON,
            PythonProcessExecutionAnalyzerPlugin(),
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
        TaintPolicy,
    ]:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name, "sample.py")
        path.write_text(source, encoding="utf-8")
        snapshot = validate_file(path, directory.name)
        module = create_project_module(
            snapshot,
            "sample.py",
            LanguageId.PYTHON,
            create_language_registry((PythonLanguagePlugin(),)),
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
        policy = python_subprocess_input_policy()
        module_taint = analyze_module_taint(
            snapshot,
            module,
            graph,
            data_flow,
            LanguageId.PYTHON,
            policy,
            PythonTaintAnalyzerPlugin(),
        )
        return snapshot, module, graph, data_flow, module_taint, policy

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
