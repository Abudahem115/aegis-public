"""Milestone 13.1 tests for neutral argument-to-parameter mapping."""

from __future__ import annotations

import dataclasses
import hashlib
import unittest
from dataclasses import FrozenInstanceError, replace
from typing import cast
from unittest.mock import patch

from tree_sitter import Node, Tree, TreeCursor

from core_engine.exceptions import VerifierContractError, VerifierResourceLimitError
from core_engine.parsers import (
    CallGraph,
    DefinitionLocation,
    LanguageId,
    create_language_registry,
    create_project_module,
    link_project_modules,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers import (
    CallArgumentKind,
    InterproceduralCompleteness,
    InterproceduralFlow,
    InterproceduralModuleInput,
    ParameterKind,
    build_project_interprocedural_flow,
    validate_interprocedural_flow,
)
from core_engine.verifiers.languages.python import (
    PythonInterproceduralFlowPlugin,
)

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


class InterproceduralArgumentBindingTests(unittest.TestCase):
    def test_maps_supported_signature_without_treating_default_as_argument(
        self,
    ) -> None:
        inputs, graph = self._project(
            {
                "app": (
                    "def target(a, /, b=1, *, c):\n"
                    "    pass\n\n"
                    "def main():\n"
                    '    target(input(), c="fixed")\n'
                )
            }
        )

        result = self._flow(inputs, graph)

        self.assertIs(result.completeness, InterproceduralCompleteness.COMPLETE)
        self.assertEqual(("a", "c"), tuple(x.parameter_name for x in result.bindings))
        self.assertEqual(
            (ParameterKind.POSITIONAL_ONLY, ParameterKind.KEYWORD_ONLY),
            tuple(x.parameter_kind for x in result.bindings),
        )
        self.assertEqual(
            (CallArgumentKind.POSITIONAL, CallArgumentKind.KEYWORD),
            tuple(x.argument_kind for x in result.bindings),
        )
        self.assertEqual((0, None), tuple(x.argument_position for x in result.bindings))
        self.assertEqual((None, "c"), tuple(x.argument_name for x in result.bindings))
        self.assertNotIn("b", tuple(x.parameter_name for x in result.bindings))
        self.assertEqual((), result.uncertainties)
        with self.assertRaises(FrozenInstanceError):
            result.bindings[0].parameter_name = "changed"  # type: ignore[misc]

    def test_maps_same_semantics_across_two_modules(self) -> None:
        inputs, graph = self._project(
            {
                "executor": ("def execute(command):\n    return command\n"),
                "main": (
                    "from executor import execute\n\n"
                    "def start():\n"
                    "    execute(input())\n"
                ),
            }
        )

        result = self._flow(inputs, graph)

        self.assertIs(result.completeness, InterproceduralCompleteness.COMPLETE)
        self.assertEqual(1, len(result.bindings))
        binding = result.bindings[0]
        self.assertEqual("main", binding.caller_module_id)
        self.assertEqual("executor", binding.callee_module_id)
        self.assertEqual("command", binding.parameter_name)
        self.assertNotEqual(
            binding.caller_source_sha256,
            binding.callee_source_sha256,
        )

    def test_dynamic_omitted_default_is_partial_but_explicit_binding_is_exact(
        self,
    ) -> None:
        inputs, graph = self._project(
            {
                "app": (
                    "def target(value, option=make()):\n"
                    "    pass\n\n"
                    "def main():\n"
                    '    target("fixed")\n'
                )
            }
        )

        result = self._flow(inputs, graph)

        self.assertIs(result.completeness, InterproceduralCompleteness.PARTIAL)
        self.assertEqual(("value",), tuple(x.parameter_name for x in result.bindings))
        self.assertEqual(
            ("python.dynamic_default_semantics_unsupported",),
            tuple(x.reason for x in result.uncertainties),
        )

    def test_star_argument_is_scoped_uncertainty_without_guessed_binding(self) -> None:
        inputs, graph = self._project(
            {
                "app": (
                    "def target(value):\n"
                    "    pass\n\n"
                    "def main(values):\n"
                    "    target(*values)\n"
                )
            }
        )

        result = self._flow(inputs, graph)

        self.assertEqual((), result.bindings)
        self.assertEqual(
            ("python.star_argument_mapping_unsupported",),
            tuple(x.reason for x in result.uncertainties),
        )

    def test_double_star_argument_is_scoped_uncertainty(self) -> None:
        inputs, graph = self._project(
            {
                "app": (
                    "def target(value):\n"
                    "    pass\n\n"
                    "def main(values):\n"
                    "    target(**values)\n"
                )
            }
        )

        result = self._flow(inputs, graph)

        self.assertEqual((), result.bindings)
        self.assertEqual(
            ("python.double_star_argument_mapping_unsupported",),
            tuple(x.reason for x in result.uncertainties),
        )

    def test_positional_only_keyword_mismatch_emits_no_partial_binding(self) -> None:
        inputs, graph = self._project(
            {
                "app": (
                    "def target(first, /, *, second):\n"
                    "    pass\n\n"
                    "def main(value):\n"
                    "    target(first=value, second=value)\n"
                )
            }
        )

        result = self._flow(inputs, graph)

        self.assertEqual((), result.bindings)
        self.assertEqual(
            ("python.positional_only_parameter_as_keyword",),
            tuple(x.reason for x in result.uncertainties),
        )

    def test_variadic_callee_is_scoped_uncertainty(self) -> None:
        inputs, graph = self._project(
            {
                "app": (
                    "def target(*values):\n"
                    "    pass\n\n"
                    "def main(value):\n"
                    "    target(value)\n"
                )
            }
        )

        result = self._flow(inputs, graph)

        self.assertEqual((), result.bindings)
        self.assertEqual(
            ("python.variadic_parameter_mapping_unsupported",),
            tuple(x.reason for x in result.uncertainties),
        )

    def test_signature_mismatch_never_emits_partial_guessed_bindings(self) -> None:
        inputs, graph = self._project(
            {
                "app": (
                    "def target(first, second):\n"
                    "    pass\n\n"
                    "def main(value):\n"
                    "    target(value)\n"
                )
            }
        )

        result = self._flow(inputs, graph)

        self.assertEqual((), result.bindings)
        self.assertEqual(
            ("python.missing_required_argument",),
            tuple(x.reason for x in result.uncertainties),
        )

    def test_decorated_callee_is_not_treated_as_original_signature(self) -> None:
        inputs, graph = self._project(
            {
                "app": (
                    "def decorator(function):\n"
                    "    return function\n\n"
                    "@decorator\n"
                    "def target(value):\n"
                    "    pass\n\n"
                    "def main(value):\n"
                    "    target(value)\n"
                )
            }
        )

        result = self._flow(inputs, graph)

        self.assertEqual((), result.bindings)
        self.assertEqual(
            ("python.decorated_callee_mapping_unsupported",),
            tuple(x.reason for x in result.uncertainties),
        )

    def test_resolved_class_call_is_not_treated_as_function_signature(self) -> None:
        inputs, graph = self._project(
            {"app": ("class Target:\n    pass\n\ndef main():\n    Target()\n")}
        )

        result = self._flow(inputs, graph)

        self.assertEqual((), result.bindings)
        self.assertEqual(
            ("common.non_function_callee_mapping_unsupported",),
            tuple(x.reason for x in result.uncertainties),
        )

    def test_module_level_caller_is_preserved_without_invented_function(self) -> None:
        inputs, graph = self._project(
            {"app": 'def target(value):\n    pass\n\ntarget("fixed")\n'}
        )

        result = self._flow(inputs, graph)

        self.assertEqual(1, len(result.bindings))
        self.assertIsNone(result.bindings[0].caller_definition_id)
        self.assertEqual("value", result.bindings[0].parameter_name)

    def test_unresolved_unrelated_call_does_not_make_neutral_result_partial(
        self,
    ) -> None:
        inputs, graph = self._project(
            {"app": "def main(value):\n    external(value)\n"}
        )

        result = self._flow(inputs, graph)

        self.assertIs(result.completeness, InterproceduralCompleteness.COMPLETE)
        self.assertEqual((), result.evaluated_call_edge_ids)
        self.assertEqual((), result.bindings)
        self.assertEqual((), result.uncertainties)

    def test_result_is_deterministic_when_explicit_input_order_changes(self) -> None:
        inputs, graph = self._project(
            {
                "executor": "def execute(value):\n    pass\n",
                "main": (
                    "from executor import execute\n"
                    "def main(value):\n"
                    "    execute(value)\n"
                ),
            }
        )

        first = self._flow(inputs, graph)
        second = self._flow(tuple(reversed(inputs)), graph)

        self.assertEqual(first, second)
        self.assertEqual(first.result_id, second.result_id)
        self.assertEqual(first.call_graph_sha256, second.call_graph_sha256)

    def test_rejects_canonical_looking_but_forged_callee_edge(self) -> None:
        inputs, graph = self._project(
            {
                "left": "def execute(value):\n    pass\n",
                "right": "def execute(value):\n    pass\n",
                "main": (
                    "from left import execute\ndef main(value):\n    execute(value)\n"
                ),
            }
        )
        right_module = next(x.module for x in inputs if x.module.module_id == "right")
        right_definition = right_module.parsed_module.definitions[0]
        forged_edge = replace(
            graph.edges[0],
            callee=DefinitionLocation(
                module_id="right",
                definition_id=right_definition.definition_id,
                qualified_name=right_definition.qualified_name,
            ),
        )
        forged_graph = replace(graph, edges=(forged_edge,))

        with self.assertRaises(VerifierContractError):
            self._flow(inputs, forged_graph)

    def test_rejects_snapshot_module_cross_provenance(self) -> None:
        inputs, graph = self._project({"app": "def target(value):\n    pass\n"})
        original = inputs[0]
        altered_content = b"def other(value):\n    pass\n"
        altered_snapshot = self._snapshot("app", altered_content)
        mismatched = (
            InterproceduralModuleInput(
                snapshot=altered_snapshot,
                module=original.module,
            ),
        )

        with self.assertRaises(VerifierContractError):
            self._flow(mismatched, graph)

    def test_rejects_forged_output_parameter_provenance(self) -> None:
        inputs, graph = self._project(
            {
                "app": (
                    "def target(value):\n"
                    "    pass\n"
                    "def main(value):\n"
                    "    target(value)\n"
                )
            }
        )
        result = self._flow(inputs, graph)
        forged_binding = replace(result.bindings[0], parameter_name="other")
        forged_result = replace(result, bindings=(forged_binding,))

        with self.assertRaises(VerifierContractError):
            validate_interprocedural_flow(forged_result, inputs, graph)

    def test_enforces_explicit_python_call_argument_budget(self) -> None:
        inputs, graph = self._project(
            {
                "app": (
                    "def target(first, second):\n"
                    "    pass\n"
                    "def main():\n"
                    "    target(1, 2)\n"
                )
            }
        )

        with (
            patch(
                "core_engine.verifiers.languages.python."
                "python_interprocedural_mapper.MAX_PYTHON_ARGUMENTS_PER_CALL",
                1,
            ),
            self.assertRaises(VerifierResourceLimitError),
        ):
            self._flow(inputs, graph)

    def test_public_result_contains_no_security_verdict_or_native_syntax(self) -> None:
        inputs, graph = self._project(
            {
                "app": (
                    "def target(value):\n"
                    "    pass\n"
                    "def main(value):\n"
                    "    target(value)\n"
                )
            }
        )

        result = self._flow(inputs, graph)

        binding_fields = {
            field.name for field in dataclasses.fields(result.bindings[0])
        }
        self.assertTrue(
            {"is_tainted", "is_shell_command", "cwe_id"}.isdisjoint(binding_fields)
        )
        self.assertFalse(self._contains_native_syntax(result))

    def _project(
        self,
        sources: dict[str, str],
    ) -> tuple[tuple[InterproceduralModuleInput, ...], CallGraph]:
        values: list[InterproceduralModuleInput] = []
        for module_id, source in sources.items():
            content = source.encode("utf-8")
            snapshot = self._snapshot(module_id, content)
            relative_path = module_id.replace(".", "/") + ".py"
            module = create_project_module(
                snapshot,
                relative_path,
                LanguageId.PYTHON,
                PYTHON_REGISTRY,
            )
            values.append(InterproceduralModuleInput(snapshot=snapshot, module=module))
        inputs = tuple(values)
        graph = link_project_modules(
            tuple(value.module for value in inputs),
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )
        return inputs, graph

    def _flow(
        self,
        inputs: tuple[InterproceduralModuleInput, ...],
        graph: CallGraph,
    ) -> InterproceduralFlow:
        return build_project_interprocedural_flow(
            inputs,
            graph,
            LanguageId.PYTHON,
            PythonInterproceduralFlowPlugin(),
        )

    @staticmethod
    def _snapshot(module_id: str, content: bytes) -> FileSnapshot:
        return FileSnapshot(
            path=f"C:\\validated\\{module_id.replace('.', '_')}.py",
            content=content,
            size_bytes=len(content),
            non_empty_line_count=sum(
                bool(line.strip()) for line in content.splitlines()
            ),
            sha256=hashlib.sha256(content).hexdigest(),
        )

    def _contains_native_syntax(self, value: object) -> bool:
        if isinstance(value, (Node, Tree, TreeCursor)):
            return True
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            return any(
                self._contains_native_syntax(getattr(value, field.name))
                for field in dataclasses.fields(value)
            )
        if isinstance(value, tuple):
            return any(
                self._contains_native_syntax(item)
                for item in cast(tuple[object, ...], value)
            )
        return False


if __name__ == "__main__":
    unittest.main()
