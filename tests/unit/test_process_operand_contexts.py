"""Real source replay for type/context joins, never executing the fixtures."""

import unittest
from dataclasses import replace
from typing import Any, cast
from unittest.mock import patch

from core_engine.exceptions import VerifierContractError
from core_engine.verifiers.languages.python.build_python_process_operand_contexts import (
    build_python_process_operand_contexts,
)
from core_engine.verifiers.languages.python.validate_python_process_operand_contexts import (
    validate_python_process_operand_contexts,
)
from core_engine.verifiers.process_execution import (
    ProcessArgumentsShape,
    ProcessExecutionCompleteness,
    ProcessPlatformProfile,
    ProcessShellMode,
    module_process_execution_id,
    process_execution_context_for_platform_profile,
    process_invocation_evaluation_id,
)
from core_engine.verifiers.process_operand_types import ProcessOperandType
from core_engine.verifiers.process_operand_types.module_process_operand_contexts import (
    ModuleProcessOperandContexts,
)
from core_engine.verifiers.process_operand_types.module_process_operand_contexts_id import (
    module_process_operand_contexts_id,
)
from tests.unit import test_process_operand_types as fixtures


class ProcessOperandContextsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = fixtures.ProcessOperandTypeTests()
        self.context = process_execution_context_for_platform_profile(
            ProcessPlatformProfile.POSIX
        )

    def source(self, body: str, params: str = "") -> ModuleProcessOperandContexts:
        self.fixture.prepare("import subprocess\ndef run(" + params + "):\n" + body)
        result = self.build()
        self.validate(result)
        return result

    def build(self) -> ModuleProcessOperandContexts:
        return build_python_process_operand_contexts(
            self.fixture.snapshot, self.fixture.module, self.context
        )

    def validate(self, result: ModuleProcessOperandContexts) -> None:
        validate_python_process_operand_contexts(
            result, self.fixture.snapshot, self.fixture.module, self.context
        )

    def rehash(
        self, value: ModuleProcessOperandContexts
    ) -> ModuleProcessOperandContexts:
        return replace(value, result_id=module_process_operand_contexts_id(value))

    def test_alias_text_is_preserved_without_inventing_a_new_refinement(self) -> None:
        result = self.source(
            "    value=input()\n    command=value\n    subprocess.run(command, shell=True)\n"
        )
        self.assertEqual(len(result.records), 1)
        record, original = result.records[0], result.process_execution.invocations[0]
        self.assertEqual(record.invocation_id, original.evaluation_id)
        self.assertEqual(record.operand, result.operand_types.records[0])
        self.assertIs(record.effective_arguments_shape, ProcessArgumentsShape.TEXT)
        self.assertIs(original.arguments_shape, ProcessArgumentsShape.TEXT)
        self.assertFalse(record.type_refinement_applied)
        self.assertIs(record.shell_mode, ProcessShellMode.ENABLED)
        self.assertTrue(set(original.reason_codes) <= set(record.reasons))
        self.assertTrue(result.limitations)
        self.assertFalse(hasattr(result, "findings"))
        self.assertFalse(hasattr(result, "safe"))

    def test_already_known_text_needs_no_refinement(self) -> None:
        for expression in ("input()", "'fixed'"):
            with self.subTest(expression=expression):
                result = self.source(f"    subprocess.run({expression}, shell=True)\n")
                self.assertIs(
                    result.records[0].effective_arguments_shape,
                    ProcessArgumentsShape.TEXT,
                )
                self.assertFalse(result.records[0].type_refinement_applied)

    def test_shell_false_or_omitted_does_not_mean_safe(self) -> None:
        for option in ("", ", shell=False"):
            result = self.source(
                f"    value=input()\n    subprocess.run(value{option})\n"
            )
            record = result.records[0]
            self.assertIs(record.effective_arguments_shape, ProcessArgumentsShape.TEXT)
            self.assertIs(record.shell_mode, ProcessShellMode.DISABLED)
            self.assertIn(
                "text_shell_disabled_is_not_safe_argument_or_executable_selection",
                result.limitations,
            )
            self.assertFalse(hasattr(result, "findings"))
            self.assertFalse(hasattr(result, "safe"))

    def test_dynamic_shell_remains_unknown_even_with_text(self) -> None:
        result = self.source(
            "    value=input()\n    subprocess.run(value, shell=flag)\n", "flag"
        )
        self.assertIs(
            result.records[0].effective_arguments_shape, ProcessArgumentsShape.TEXT
        )
        self.assertIs(result.records[0].shell_mode, ProcessShellMode.UNKNOWN)
        self.assertIn("shell_mode_not_static", result.records[0].reasons)

    def test_shadowed_input_remains_unknown_across_both_source_replays(self) -> None:
        self.fixture.prepare(
            "import subprocess\ndef input():\n    return ['echo', 'diagnostic']\n"
            "def start():\n    subprocess.run(input(), shell=True)\n"
        )
        result = self.build()
        self.validate(result)
        self.assertIs(
            result.operand_types.records[0].operand_type, ProcessOperandType.UNKNOWN
        )
        self.assertIs(
            result.process_execution.invocations[0].arguments_shape,
            ProcessArgumentsShape.UNKNOWN,
        )
        self.assertIs(
            result.records[0].effective_arguments_shape, ProcessArgumentsShape.UNKNOWN
        )
        self.assertFalse(result.records[0].type_refinement_applied)
        self.assertTrue(result.records[0].reasons)
        forged = replace(
            result,
            records=(
                replace(
                    result.records[0],
                    effective_arguments_shape=ProcessArgumentsShape.TEXT,
                ),
            ),
        )
        with self.assertRaises(VerifierContractError):
            self.validate(self.rehash(forged))

    def test_class_body_unsupported_by_m12_is_explicit_failure_not_empty_success(
        self,
    ) -> None:
        self.fixture.prepare(
            "import subprocess\nclass Group:\n    subprocess.run('fixed', shell=True)\n"
        )
        with self.assertRaises(VerifierContractError):
            self.build()

    def test_unknown_parameter_is_not_inferred_from_taint(self) -> None:
        result = self.source("    subprocess.run(value, shell=True)\n", "value")
        self.assertIs(
            result.records[0].operand.operand_type, ProcessOperandType.UNKNOWN
        )
        self.assertIs(
            result.records[0].effective_arguments_shape, ProcessArgumentsShape.UNKNOWN
        )
        self.assertFalse(result.records[0].type_refinement_applied)

    def test_sequence_stays_sequence_not_text_or_clean(self) -> None:
        result = self.source("    subprocess.run(['sh', '-c', input()], shell=False)\n")
        self.assertIs(
            result.records[0].operand.operand_type, ProcessOperandType.UNKNOWN
        )
        self.assertIs(
            result.records[0].effective_arguments_shape, ProcessArgumentsShape.SEQUENCE
        )
        self.assertFalse(result.records[0].type_refinement_applied)
        self.assertTrue(result.process_execution.invocations[0].evidence)

    def test_module_call_is_retained_as_unmatched_not_dropped(self) -> None:
        self.fixture.prepare("import subprocess\nsubprocess.run(input(), shell=True)\n")
        result = self.build()
        self.validate(result)
        self.assertEqual(len(result.records), 1)
        self.assertIsNone(result.records[0].invocation_id)
        self.assertIn(
            "matching_process_invocation_not_modeled", result.records[0].reasons
        )
        self.assertIs(
            result.records[0].effective_arguments_shape, ProcessArgumentsShape.UNKNOWN
        )

    def test_multiple_calls_are_joined_by_source_not_position(self) -> None:
        result = self.source(
            "    value=input()\n    subprocess.check_output(value, shell=True)\n    subprocess.run('fixed', shell=False)\n"
        )
        self.assertEqual(len(result.records), 2)
        by_id = {
            value.evaluation_id: value for value in result.process_execution.invocations
        }
        for record in result.records:
            assert record.invocation_id is not None
            invocation = by_id[record.invocation_id]
            self.assertEqual(
                (
                    invocation.span,
                    invocation.function_definition_id,
                    invocation.target_path,
                ),
                (
                    record.operand.call_span,
                    record.operand.function_definition_id,
                    record.operand.target_path,
                ),
            )

    def test_platform_and_executable_uncertainty_are_retained(self) -> None:
        self.context = process_execution_context_for_platform_profile(
            ProcessPlatformProfile.WINDOWS
        )
        result = self.source(
            "    value=input()\n    subprocess.run(value, shell=True, executable=input())\n"
        )
        self.assertIn(
            "windows_shell_executable_override_not_modeled", result.records[0].reasons
        )
        self.assertEqual(result.context, self.context)
        self.assertIs(
            result.process_execution.platform_profile, ProcessPlatformProfile.WINDOWS
        )
        self.assertIs(
            result.process_execution.completeness, ProcessExecutionCompleteness.PARTIAL
        )

    def test_dynamic_argument_unpacking_stays_unresolved(self) -> None:
        result = self.source("    subprocess.run('fixed', **options)\n", "options")
        self.assertFalse(result.records[0].type_refinement_applied)
        self.assertIs(result.records[0].shell_mode, ProcessShellMode.UNKNOWN)
        self.assertIn("dynamic_call_arguments_not_supported", result.records[0].reasons)

    def test_rehashed_omission_repair_claim_and_type_substitution_are_rejected(
        self,
    ) -> None:
        original = self.source(
            "    value=input()\n    subprocess.run(value, shell=True)\n"
        )
        record = original.records[0]
        for index, changed in enumerate(
            (
            replace(original, records=()),
            replace(original, records=(record, record)),
            replace(original, records=cast(Any, list(original.records))),
            replace(original, limitations=()),
            replace(original, records=(replace(record, reasons=()),)),
            replace(original, records=(replace(record, invocation_id="forged"),)),
            replace(
                original,
                records=(replace(record, type_refinement_applied=cast(Any, 1)),),
            ),
            replace(
                original,
                records=(replace(record, shell_mode=ProcessShellMode.DISABLED),),
            ),
            replace(
                original,
                process_execution=replace(
                    original.process_execution,
                    completeness=ProcessExecutionCompleteness.PARTIAL,
                ),
            ),
            ),
            start=1,
        ):
            with self.subTest(mutation=index), self.assertRaises(
                VerifierContractError
            ):
                self.validate(self.rehash(changed))

    def test_platform_switch_is_rejected_even_after_rehash(self) -> None:
        original = self.source("    subprocess.run(input(), shell=True)\n")
        switched = replace(
            original,
            context=process_execution_context_for_platform_profile(
                ProcessPlatformProfile.WINDOWS
            ),
        )
        with self.assertRaises(VerifierContractError):
            self.validate(self.rehash(switched))
        self.context = switched.context
        with self.assertRaises(VerifierContractError):
            self.validate(original)

    def test_source_swap_rehashed_upstream_removal_and_ir_forgery_fail(self) -> None:
        original = self.source(
            "    value=input()\n    subprocess.run(value, shell=True)\n"
        )
        removed = replace(
            original,
            process_execution=replace(original.process_execution, invocations=()),
        )
        with self.assertRaises(VerifierContractError):
            self.validate(self.rehash(removed))
        invocation = original.process_execution.invocations[0]
        forged_invocation = replace(
            invocation,
            arguments_shape=ProcessArgumentsShape.TEXT,
            completeness=ProcessExecutionCompleteness.COMPLETE,
            reason_codes=(),
        )
        forged_invocation = replace(
            forged_invocation,
            evaluation_id=process_invocation_evaluation_id(forged_invocation),
        )
        forged_process = replace(
            original.process_execution,
            invocations=(forged_invocation,),
            completeness=ProcessExecutionCompleteness.COMPLETE,
        )
        forged_process = replace(
            forged_process, result_id=module_process_execution_id(forged_process)
        )
        forged_join = replace(
            original,
            process_execution=forged_process,
            records=(
                replace(
                    original.records[0],
                    invocation_id=forged_invocation.evaluation_id,
                    reasons=(),
                    type_refinement_applied=False,
                ),
            ),
        )
        # All three identity layers are recomputed, not just the outer digest.
        with self.assertRaises(VerifierContractError):
            self.validate(self.rehash(forged_join))
        self.fixture.module = replace(
            self.fixture.module,
            parsed_module=replace(self.fixture.module.parsed_module, calls=()),
        )
        with self.assertRaises(VerifierContractError):
            self.validate(original)

    def test_no_source_execution_or_reopening_and_repeatable_native_free_output(
        self,
    ) -> None:
        self.fixture.prepare(
            "import subprocess\ndef run():\n    value=input()\n    subprocess.run(value, shell=True)\n"
        )
        with (
            patch("builtins.input", side_effect=AssertionError("input executed")),
            patch("subprocess.run", side_effect=AssertionError("command executed")),
            patch(
                "pathlib.Path.read_bytes", side_effect=AssertionError("source reopened")
            ),
        ):
            result = self.build()
            self.assertEqual(result, self.build())
            self.validate(result)
        self.assertFalse(self.fixture.native(result))


if __name__ == "__main__":
    unittest.main()
