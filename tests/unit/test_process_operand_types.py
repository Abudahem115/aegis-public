"""Source-only type proofs and attacks on their retained inventory."""

import hashlib
import unittest
from dataclasses import FrozenInstanceError, fields, is_dataclass, replace
from typing import Any, cast
from unittest.mock import patch

from tree_sitter import Node, Tree

from core_engine.exceptions import VerifierContractError, VerifierResourceLimitError
from core_engine.parsers import (
    LanguageId,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.build_python_process_operand_types import (
    build_python_process_operand_types,
)
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.languages.python.validate_python_process_operand_types import (
    validate_python_process_operand_types,
)
from core_engine.verifiers.process_operand_types import (
    ModuleProcessOperandTypes,
    ProcessOperandType,
)
from core_engine.verifiers.process_operand_types.module_process_operand_types_id import (
    module_process_operand_types_id,
)
from core_engine.verifiers.project_verification import ProjectVerificationCompleteness
from local.cli.cli_default_project_verification_config import (
    cli_default_project_verification_config,
)
from local.cli.derive_security_verdict import derive_security_verdict
from local.cli.security_verdict_status import SecurityVerdictStatus


class ProcessOperandTypeTests(unittest.TestCase):
    def prepare(self, source: str) -> None:
        content = source.encode("utf-8")
        self.snapshot = FileSnapshot(
            "C:/operand-type-fixtures/app.py",
            content,
            len(content),
            sum(bool(line.strip()) for line in content.splitlines()),
            hashlib.sha256(content).hexdigest(),
        )
        self.module = create_project_module(
            self.snapshot,
            "app.py",
            LanguageId.PYTHON,
            create_language_registry((PythonLanguagePlugin(),)),
        )

    def build(self) -> ModuleProcessOperandTypes:
        return build_python_process_operand_types(self.snapshot, self.module)

    def source(
        self, body: str, parameters: str = "", imports: str = "import subprocess\n"
    ) -> ModuleProcessOperandTypes:
        self.prepare(imports + f"def run({parameters}):\n" + body)
        result = self.build()
        validate_python_process_operand_types(result, self.snapshot, self.module)
        return result

    def test_literal_and_builtin_input_prove_plain_text(self) -> None:
        for expression in (
            "'echo hello'",
            "'مرحبا'",
            "input()",
            "input('prompt')",
            "('prefix' + input())",
        ):
            with self.subTest(expression=expression):
                result = self.source(f"    subprocess.run({expression}, shell=True)\n")
                self.assertEqual(len(result.records), 1)
                self.assertIs(result.records[0].operand_type, ProcessOperandType.TEXT)
                self.assertEqual(result.records[0].reasons, ())

    def test_two_local_assignments_keep_every_dependency(self) -> None:
        result = self.source(
            "    first = input()\n    second = first\n    subprocess.run(second, shell=True)\n"
        )
        record = result.records[0]
        self.assertIs(record.operand_type, ProcessOperandType.TEXT)
        self.assertEqual(len(record.reaching_definition_ids), 2)
        self.assertEqual(len(record.dependency_spans), 3)

    def test_every_reaching_branch_must_prove_text(self) -> None:
        for alternative, expected in (
            ("'other'", ProcessOperandType.TEXT),
            ("9", ProcessOperandType.UNKNOWN),
            ("provider()", ProcessOperandType.UNKNOWN),
        ):
            with self.subTest(alternative=alternative):
                result = self.source(
                    f"    if flag:\n        command = 'fixed'\n    else:\n        command = {alternative}\n    subprocess.run(command, shell=True)\n",
                    "flag",
                )
                self.assertIs(result.records[0].operand_type, expected)
                self.assertEqual(len(result.records[0].reaching_definition_ids), 2)

    def test_unbound_alternative_and_parameter_are_unknown(self) -> None:
        for body, params in (
            (
                "    if flag:\n        command = 'fixed'\n    subprocess.run(command, shell=True)\n",
                "flag",
            ),
            ("    subprocess.run(command, shell=True)\n", "command"),
        ):
            with self.subTest(body=body):
                result = self.source(body, params)
                self.assertIs(
                    result.records[0].operand_type, ProcessOperandType.UNKNOWN
                )
                self.assertTrue(result.records[0].reasons)

    def test_overwritten_parameter_uses_only_its_actual_reaching_assignment(
        self,
    ) -> None:
        result = self.source(
            "    command = 'fixed'\n    subprocess.run(command, shell=True)\n",
            "command",
        )
        self.assertIs(result.records[0].operand_type, ProcessOperandType.TEXT)
        self.assertEqual(len(result.records[0].reaching_definition_ids), 1)

    def test_taint_does_not_prove_type_after_conversion_or_reassignment(self) -> None:
        for rhs in (
            "[value]",
            "str(value)",
            "shlex.quote(value)",
            "value.encode()",
            "provider(value)",
        ):
            with self.subTest(rhs=rhs):
                result = self.source(
                    f"    value = input()\n    command = {rhs}\n    subprocess.run(command, shell=True)\n"
                )
                self.assertIs(
                    result.records[0].operand_type, ProcessOperandType.UNKNOWN
                )

    def test_bytes_fstrings_and_sequences_remain_unknown_not_clean(self) -> None:
        for expression in (
            "b'echo'",
            "f'{input()}'",
            "['echo', input()]",
            "('echo',)",
            "3",
        ):
            with self.subTest(expression=expression):
                result = self.source(f"    subprocess.run({expression}, shell=False)\n")
                self.assertIs(
                    result.records[0].operand_type, ProcessOperandType.UNKNOWN
                )

    def test_input_shadowing_and_subprocess_rebinding_refuse_proof(self) -> None:
        cases = (
            (
                "    subprocess.run(input(), shell=True)\n",
                "input",
                "import subprocess\n",
            ),
            (
                "    subprocess.run(input(), shell=True)\n",
                "",
                "import subprocess\ndef input():\n    return []\n",
            ),
            (
                "    subprocess = provider()\n    subprocess.run('literal', shell=True)\n",
                "",
                "import subprocess\n",
            ),
            ("    subprocess.run('literal', shell=True)\n", "", ""),
        )
        for body, params, imports in cases:
            with self.subTest(body=body, params=params, imports=imports):
                result = self.source(body, params, imports)
                self.assertIs(
                    result.records[0].operand_type, ProcessOperandType.UNKNOWN
                )

    def test_enclosing_subprocess_shadowing_refuses_canonical_identity(self) -> None:
        for outer_binding in (
            "def outer(subprocess):\n",
            "def outer():\n    subprocess = provider()\n",
            "def outer():\n    import other as subprocess\n",
        ):
            with self.subTest(outer_binding=outer_binding):
                self.prepare(
                    "import subprocess\n"
                    + outer_binding
                    + "    def inner():\n"
                    + "        subprocess.run(input(), shell=True)\n"
                    + "    return inner\n"
                )
                result = self.build()
                self.assertEqual(len(result.records), 1)
                self.assertIs(
                    result.records[0].operand_type, ProcessOperandType.UNKNOWN
                )
                self.assertIn(
                    "canonical_subprocess_identity_not_proven",
                    result.records[0].reasons,
                )

    def test_keywords_comments_and_all_canonical_apis_are_retained(self) -> None:
        body = "    value = input()\n" + "".join(
            f"    subprocess.{name}(\n        # comment\n        args=value, shell=True)\n"
            for name in ("run", "Popen", "call", "check_call", "check_output")
        )
        result = self.source(body)
        self.assertEqual(len(result.records), 5)
        self.assertTrue(
            all(
                record.operand_type is ProcessOperandType.TEXT
                for record in result.records
            )
        )

    def test_dynamic_or_ambiguous_operand_positions_remain_unknown(self) -> None:
        for expression in ("*values", "'fixed', **options", "'fixed', args='other'"):
            with self.subTest(expression=expression):
                result = self.source(f"    subprocess.run({expression})\n")
                self.assertIs(
                    result.records[0].operand_type, ProcessOperandType.UNKNOWN
                )
                self.assertIsNone(result.records[0].operand_span)

    def test_module_call_is_explicit_and_alias_is_a_declared_limit(self) -> None:
        self.prepare("import subprocess\nsubprocess.run('fixed')\n")
        result = self.build()
        self.assertEqual(len(result.records), 1)
        self.assertIsNone(result.records[0].function_definition_id)
        self.assertIs(result.records[0].operand_type, ProcessOperandType.UNKNOWN)
        alias = self.source(
            "    sp.run('fixed')\n", imports="import subprocess as sp\n"
        )
        self.assertEqual(alias.records, ())
        self.assertIn(
            "canonical_subprocess_calls_in_function_bodies_only", alias.limitations
        )

    def test_loop_cycle_and_global_dataflow_do_not_create_type_proofs(self) -> None:
        for body in (
            "    value = 'x'\n    while flag:\n        value = value + 'y'\n    subprocess.run(value)\n",
            "    global value\n    value = 'x'\n    subprocess.run(value)\n",
        ):
            result = self.source(body, "flag")
            self.assertIs(result.records[0].operand_type, ProcessOperandType.UNKNOWN)

    def test_replay_rejects_rehashed_omission_definition_and_type_forgery(self) -> None:
        original = self.source("    value = input()\n    subprocess.run(value)\n")
        record = original.records[0]
        for changed in (
            replace(original, records=()),
            replace(original, records=(record, record)),
            replace(original, records=(replace(record, reaching_definition_ids=()),)),
            replace(
                original, records=(replace(record, operand_type=cast(Any, "TEXT")),)
            ),
            replace(original, assumptions=()),
            replace(original, source_sha256="0" * 64),
        ):
            changed = replace(
                changed, result_id=module_process_operand_types_id(changed)
            )
            with self.assertRaises(VerifierContractError):
                validate_python_process_operand_types(
                    changed, self.snapshot, self.module
                )

    def test_validly_rehashed_changed_source_and_forged_parser_ir_are_rejected(
        self,
    ) -> None:
        original = self.source("    value = 'text'\n    subprocess.run(value)\n")
        self.prepare(
            "import subprocess\ndef run():\n    value = 1\n    subprocess.run(value)\n"
        )
        changed = replace(original, source_sha256=self.snapshot.sha256)
        changed = replace(changed, result_id=module_process_operand_types_id(changed))
        with self.assertRaises(VerifierContractError):
            validate_python_process_operand_types(changed, self.snapshot, self.module)
        self.module = replace(
            self.module, parsed_module=replace(self.module.parsed_module, calls=())
        )
        with self.assertRaises(VerifierContractError):
            self.build()

    def test_unknown_cannot_be_promoted_or_its_dependencies_rewritten(self) -> None:
        original = self.source("    value = provider()\n    subprocess.run(value)\n")
        record = original.records[0]
        self.assertIs(record.operand_type, ProcessOperandType.UNKNOWN)
        self.assertTrue(record.dependency_spans)
        for altered in (
            replace(record, operand_type=ProcessOperandType.TEXT, reasons=()),
            replace(record, dependency_spans=()),
            replace(record, operand_span=record.call_span),
            replace(record, function_definition_id="forged"),
        ):
            changed = replace(original, records=(altered,))
            changed = replace(
                changed, result_id=module_process_operand_types_id(changed)
            )
            with self.assertRaises(VerifierContractError):
                validate_python_process_operand_types(
                    changed, self.snapshot, self.module
                )

    def test_reordered_inventory_mutability_and_parser_identity_are_rejected(
        self,
    ) -> None:
        original = self.source(
            "    subprocess.run(input())\n    subprocess.call('fixed')\n"
        )
        self.assertEqual(len(original.records), 2)
        identity = original.parser_identity
        for changed in (
            replace(original, records=tuple(reversed(original.records))),
            replace(original, records=cast(Any, list(original.records))),
            replace(original, parser_identity=(*identity[:4], 99, identity[5])),
        ):
            changed = replace(
                changed, result_id=module_process_operand_types_id(changed)
            )
            with self.assertRaises(VerifierContractError):
                validate_python_process_operand_types(
                    changed, self.snapshot, self.module
                )

    def test_text_proof_does_not_clear_existing_project_security_gaps(self) -> None:
        self.prepare(
            "import subprocess\ndef run():\n    value = input()\n    subprocess.run(value, shell=True)\n"
        )
        verifier = PythonProjectVerifier(cli_default_project_verification_config())
        before = verifier.analyze(((self.snapshot, self.module),))
        proof = self.build()
        self.assertIs(proof.records[0].operand_type, ProcessOperandType.TEXT)
        validate_python_process_operand_types(proof, self.snapshot, self.module)
        after = verifier.analyze(((self.snapshot, self.module),))
        self.assertEqual(before, after)
        self.assertIs(after.completeness, ProjectVerificationCompleteness.PARTIAL)
        self.assertIn(
            "family_coverage_modeled_surface_without_conclusive_evaluation",
            {item.reason_code for item in after.limitations},
        )
        self.assertIn(
            derive_security_verdict(after).status,
            (
                SecurityVerdictStatus.INCONCLUSIVE,
                SecurityVerdictStatus.FINDINGS_DETECTED,
            ),
        )

    def test_proof_budget_is_explicit_unknown_not_partial_success(self) -> None:
        self.prepare(
            "import subprocess\ndef run():\n    a = input()\n    subprocess.run(a)\n"
        )
        with patch(
            "core_engine.verifiers.languages.python.python_process_operand_type_analyzer.MAX_OPERAND_TYPE_STEPS",
            0,
        ):
            record = self.build().records[0]
        self.assertIs(record.operand_type, ProcessOperandType.UNKNOWN)
        self.assertIn("local_text_proof_budget_exceeded", record.reasons)
        with (
            patch(
                "core_engine.verifiers.languages.python.build_python_process_operand_types.MAX_OPERAND_TYPE_CALLS",
                0,
            ),
            self.assertRaises(VerifierResourceLimitError),
        ):
            self.build()

    def test_snapshot_only_immutable_native_free_and_repeatable(self) -> None:
        self.prepare("import subprocess\ndef run():\n    subprocess.run(input())\n")
        with (
            patch(
                "pathlib.Path.read_bytes", side_effect=AssertionError("source reopened")
            ),
            patch("builtins.input", side_effect=AssertionError("source executed")),
        ):
            result = self.build()
            self.assertEqual(result, self.build())
            validate_python_process_operand_types(result, self.snapshot, self.module)
        self.assertFalse(self.native(result))
        self.assertFalse(hasattr(result, "safe"))
        self.assertFalse(hasattr(result, "findings"))
        with self.assertRaises(FrozenInstanceError):
            result.result_id = "changed"  # type: ignore[misc]

    def native(self, value: object) -> bool:
        if isinstance(value, (Node, Tree)):
            return True
        if is_dataclass(value) and not isinstance(value, type):
            return any(
                self.native(getattr(value, field.name)) for field in fields(value)
            )
        if isinstance(value, tuple):
            return any(self.native(item) for item in cast(tuple[object, ...], value))
        return False


if __name__ == "__main__":
    unittest.main()
