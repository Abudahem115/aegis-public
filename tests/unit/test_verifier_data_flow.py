"""Closure tests for bounded function-local reaching definitions."""

import dataclasses
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import cast
from unittest.mock import patch

from tree_sitter import Node, Tree, TreeCursor

from core_engine.exceptions import VerifierContractError, VerifierResourceLimitError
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
    DataFlowCompleteness,
    DefinitionKind,
    FunctionDataFlow,
    ModuleCFG,
    ModuleDataFlow,
    ReachingDefinition,
    VariableDefinition,
    build_module_cfg,
    build_module_data_flow,
    validate_function_data_flow,
)
from core_engine.verifiers.languages.python import (
    PythonCFGBuilderPlugin,
    PythonDataFlowBuilderPlugin,
)


class PythonDataFlowVerticalSliceTests(unittest.TestCase):
    def test_sequential_assignments_kill_earlier_unbound_state(self) -> None:
        source = (
            "def run(source):\n"
            "    first = source\n"
            "    second = first\n"
            "    return second\n"
        )
        snapshot, _, graph, flow = self._build(source)
        result = flow.functions[0]

        self.assertEqual("0.1.0", flow.data_flow_schema_version)
        self.assertIs(result.completeness, DataFlowCompleteness.COMPLETE)
        self.assertEqual(
            (
                ("first", "unbound"),
                ("second", "unbound"),
                ("source", "parameter"),
                ("first", "assignment"),
                ("second", "assignment"),
            ),
            tuple((value.name, value.kind.value) for value in result.definitions),
        )
        self.assertEqual(
            (
                ("source", "parameter"),
                ("first", "assignment"),
                ("second", "assignment"),
            ),
            self._relation_name_kinds(snapshot, result),
        )
        validate_function_data_flow(result, graph.functions[0])

    def test_branch_preserves_explicit_possible_unbound_state(self) -> None:
        source = "def run(flag):\n    if flag:\n        value = 1\n    return value\n"
        snapshot, _, _, flow = self._build(source)
        result = flow.functions[0]
        return_use = next(
            value
            for value in result.uses
            if self._text(snapshot, value.span) == "value"
        )
        reaching_kinds = {
            self._definition(result, relation.definition_id).kind
            for relation in result.reaching_definitions
            if relation.use_id == return_use.use_id
        }

        self.assertEqual(
            {DefinitionKind.UNBOUND, DefinitionKind.ASSIGNMENT},
            reaching_kinds,
        )

    def test_local_annotation_without_value_remains_unbound(self) -> None:
        source = "def run():\n    value: int\n    return value\n"
        snapshot, _, _, flow = self._build(source)
        result = flow.functions[0]
        use = next(
            value
            for value in result.uses
            if self._text(snapshot, value.span) == "value"
        )
        reaching_kinds = {
            self._definition(result, relation.definition_id).kind
            for relation in result.reaching_definitions
            if relation.use_id == use.use_id
        }

        self.assertEqual({DefinitionKind.UNBOUND}, reaching_kinds)

    def test_branch_merge_returns_both_runtime_definitions(self) -> None:
        source = (
            "def run(seed, replacement, flag):\n"
            "    value = seed\n"
            "    if flag:\n"
            "        value = replacement\n"
            "    consume(value)\n"
        )
        snapshot, _, _, flow = self._build(source)
        result = flow.functions[0]
        use = next(
            value
            for value in result.uses
            if self._text(snapshot, value.span) == "value"
        )
        starts = {
            self._definition(result, relation.definition_id).span.start_byte
            for relation in result.reaching_definitions
            if relation.use_id == use.use_id
        }
        assignment_starts = {
            value.span.start_byte
            for value in result.definitions
            if value.name == "value" and value.kind is DefinitionKind.ASSIGNMENT
        }

        self.assertEqual(assignment_starts, starts)

    def test_loop_fixed_point_includes_zero_and_repeated_iteration_paths(self) -> None:
        source = (
            "def run(seed, items):\n"
            "    value = seed\n"
            "    for item in items:\n"
            "        consume(value)\n"
            "        value = item\n"
            "    return value\n"
        )
        snapshot, _, _, flow = self._build(source)
        result = flow.functions[0]
        value_uses = tuple(
            value
            for value in result.uses
            if self._text(snapshot, value.span) == "value"
        )
        self.assertEqual(2, len(value_uses))
        assignment_starts = {
            value.span.start_byte
            for value in result.definitions
            if value.name == "value" and value.kind is DefinitionKind.ASSIGNMENT
        }
        for use in value_uses:
            reaching_starts = {
                self._definition(result, relation.definition_id).span.start_byte
                for relation in result.reaching_definitions
                if relation.use_id == use.use_id
            }
            self.assertEqual(assignment_starts, reaching_starts)

    def test_for_exhaustion_does_not_invent_a_zero_iteration_target(self) -> None:
        source = (
            "def run(items):\n"
            "    for item in items:\n"
            "        consume(item)\n"
            "    return item\n"
        )
        snapshot, _, _, flow = self._build(source)
        result = flow.functions[0]
        item_uses = tuple(
            value for value in result.uses if self._text(snapshot, value.span) == "item"
        )
        self.assertEqual(2, len(item_uses))
        body_kinds = {
            self._definition(result, relation.definition_id).kind
            for relation in result.reaching_definitions
            if relation.use_id == item_uses[0].use_id
        }
        after_kinds = {
            self._definition(result, relation.definition_id).kind
            for relation in result.reaching_definitions
            if relation.use_id == item_uses[1].use_id
        }

        self.assertEqual({DefinitionKind.ITERATION_TARGET}, body_kinds)
        self.assertEqual(
            {DefinitionKind.UNBOUND, DefinitionKind.ITERATION_TARGET},
            after_kinds,
        )

    def test_augmented_assignment_reads_old_value_then_defines_new_value(self) -> None:
        source = (
            "def run(seed, delta):\n"
            "    value = seed\n"
            "    value += delta\n"
            "    return value\n"
        )
        snapshot, _, _, flow = self._build(source)
        result = flow.functions[0]
        value_uses = tuple(
            value
            for value in result.uses
            if self._text(snapshot, value.span) == "value"
        )
        self.assertEqual(2, len(value_uses))
        first_reaching = {
            self._definition(result, relation.definition_id).kind
            for relation in result.reaching_definitions
            if relation.use_id == value_uses[0].use_id
        }
        second_reaching = {
            self._definition(result, relation.definition_id).kind
            for relation in result.reaching_definitions
            if relation.use_id == value_uses[1].use_id
        }
        self.assertEqual({DefinitionKind.ASSIGNMENT}, first_reaching)
        self.assertEqual({DefinitionKind.AUGMENTED_ASSIGNMENT}, second_reaching)

    def test_unpack_targets_are_not_reads_but_mutation_receivers_are(self) -> None:
        source = (
            "def run(pair, obj, values, index):\n"
            "    left, right = pair\n"
            "    obj.attribute = left\n"
            "    values[index] = right\n"
        )
        snapshot, _, _, flow = self._build(source)
        result = flow.functions[0]
        use_texts = tuple(self._text(snapshot, value.span) for value in result.uses)

        self.assertEqual(
            ("pair", "obj", "left", "values", "index", "right"),
            use_texts,
        )

    def test_function_local_import_is_a_runtime_definition(self) -> None:
        source = "def run():\n    import os.path\n    return os\n"
        snapshot, _, _, flow = self._build(source)
        result = flow.functions[0]
        use = next(value for value in result.uses if value.name == "os")
        kinds = {
            self._definition(result, relation.definition_id).kind
            for relation in result.reaching_definitions
            if relation.use_id == use.use_id
        }

        self.assertEqual({DefinitionKind.IMPORT}, kinds)
        self.assertEqual("os", self._text(snapshot, use.span))

    def test_global_directive_stays_outside_function_local_coverage(self) -> None:
        source = (
            "shared = 0\n"
            "def run(value):\n"
            "    global shared\n"
            "    shared = value\n"
            "    return shared\n"
        )
        _, _, _, flow = self._build(source)
        result = flow.functions[0]

        self.assertNotIn("shared", {value.name for value in result.definitions})
        self.assertNotIn("shared", {value.name for value in result.uses})
        self.assertIs(result.completeness, DataFlowCompleteness.COMPLETE)

        nonlocal_source = (
            "def outer():\n"
            "    captured = 0\n"
            "    def inner(value):\n"
            "        nonlocal captured\n"
            "        captured = value\n"
            "        return captured\n"
        )
        _, _, _, nested_flow = self._build(nonlocal_source)
        inner = next(
            function
            for function in nested_flow.functions
            if any(value.name == "value" for value in function.definitions)
        )
        self.assertNotIn(
            "captured",
            {value.name for value in inner.definitions},
        )
        self.assertNotIn("captured", {value.name for value in inner.uses})
        self.assertIs(inner.completeness, DataFlowCompleteness.COMPLETE)

    def test_dynamic_namespace_propagates_uncertainty(self) -> None:
        """M16: this fixture previously combined a CFG-level unsupported
        construct (raise) with a data-flow-level one (exec) to prove
        composition; raise now has real CFG support (see
        test_verifier_cfg.py), so this reduces to dynamic_namespace alone --
        the CFG for this function is COMPLETE, only the data flow is
        PARTIAL."""

        source = "def run(code):\n    exec(code)\n"
        _, _, _, flow = self._build(source)
        result = flow.functions[0]
        kinds = {value.syntax_kind for value in result.unsupported}

        self.assertIs(result.completeness, DataFlowCompleteness.PARTIAL)
        self.assertIn("dynamic_namespace", kinds)

    def test_walrus_delete_and_comprehension_are_explicitly_partial(self) -> None:
        cases = (
            ("named_expression", "def f(a):\n    if (x := a):\n        return x\n"),
            ("delete_statement", "def f(a):\n    x = a\n    del x\n"),
            (
                "comprehension_scope",
                "def f(items):\n    values = [x for x in items]\n",
            ),
            (
                "type_alias_binding",
                "def f():\n    type Alias = int\n",
            ),
        )
        for expected, source in cases:
            with self.subTest(expected=expected):
                _, _, _, flow = self._build(source)
                result = flow.functions[0]
                self.assertIs(result.completeness, DataFlowCompleteness.PARTIAL)
                self.assertIn(
                    expected,
                    {value.syntax_kind for value in result.unsupported},
                )

    def test_repeated_same_name_write_in_one_cfg_node_is_partial(self) -> None:
        _, _, _, flow = self._build("def run():\n    value = value = 1\n")
        result = flow.functions[0]

        self.assertIs(result.completeness, DataFlowCompleteness.PARTIAL)
        self.assertIn(
            "same_node_redefinition",
            {value.syntax_kind for value in result.unsupported},
        )

    def test_data_flow_uses_captured_bytes_and_is_deterministic(self) -> None:
        source = "def run(source):\n    value = source\n    return value\n"
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, source)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            )
            Path(snapshot.path).write_text("raise RuntimeError()\n", encoding="utf-8")
            first = build_module_data_flow(
                snapshot,
                module,
                graph,
                LanguageId.PYTHON,
                PythonDataFlowBuilderPlugin(),
            )
            second = build_module_data_flow(
                snapshot,
                module,
                graph,
                LanguageId.PYTHON,
                PythonDataFlowBuilderPlugin(),
            )

        self.assertEqual(first, second)
        self.assertEqual(snapshot.sha256, first.source_sha256)

    def test_cfg_parser_provenance_mismatch_fails_before_data_flow(self) -> None:
        source = "def run(value):\n    return value\n"
        with tempfile.TemporaryDirectory() as directory:
            snapshot, module = self._snapshot_and_module(directory, source)
            graph = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            )
            forged = replace(graph, parser_name="forged-parser")

            with self.assertRaises(VerifierContractError):
                build_module_data_flow(
                    snapshot,
                    module,
                    forged,
                    LanguageId.PYTHON,
                    PythonDataFlowBuilderPlugin(),
                )

    def test_unreachable_uses_have_no_fabricated_reaching_relation(self) -> None:
        source = (
            "def run(first, second):\n"
            "    return first\n"
            "    value = second\n"
            "    return value\n"
        )
        snapshot, _, _, flow = self._build(source)
        result = flow.functions[0]
        unreachable_use_ids = {
            value.use_id
            for value in result.uses
            if self._text(snapshot, value.span) in {"second", "value"}
        }

        self.assertFalse(
            any(
                relation.use_id in unreachable_use_ids
                for relation in result.reaching_definitions
            )
        )

    def test_contract_rejects_cross_name_reaching_relation(self) -> None:
        _, _, graph, flow = self._build(
            "def run(a, b):\n    left = a\n    right = b\n    return left\n"
        )
        result = flow.functions[0]
        left_use = next(value for value in result.uses if value.name == "left")
        right_definition = next(
            value
            for value in result.definitions
            if value.name == "right" and value.kind is DefinitionKind.ASSIGNMENT
        )
        forged_relation = ReachingDefinition(
            left_use.use_id,
            right_definition.definition_id,
        )
        forged = replace(
            result,
            reaching_definitions=tuple(
                sorted(
                    (*result.reaching_definitions, forged_relation),
                    key=lambda value: (value.use_id, value.definition_id),
                )
            ),
        )

        with self.assertRaises(VerifierContractError):
            validate_function_data_flow(forged, graph.functions[0])

    def test_malformed_reaching_identity_fails_without_hashing_crash(self) -> None:
        _, _, graph, flow = self._build("def run(value):\n    return value\n")
        result = flow.functions[0]
        malformed = ReachingDefinition(
            cast(str, []),
            result.definitions[0].definition_id,
        )
        forged = replace(result, reaching_definitions=(malformed,))

        with self.assertRaises(VerifierContractError):
            validate_function_data_flow(forged, graph.functions[0])

    def test_fixed_point_budget_fails_with_a_typed_error(self) -> None:
        source = "def run(flag):\n    if flag:\n        value = 1\n    return value\n"
        with (
            self.assertRaises(VerifierResourceLimitError),
            patch(
                "core_engine.verifiers.data_flow.solve_reaching_definitions."
                "MAX_DATA_FLOW_WORKLIST_STEPS_PER_FUNCTION",
                1,
            ),
        ):
            self._build(source)

    def test_native_tree_sitter_objects_do_not_escape_data_flow(self) -> None:
        _, _, _, flow = self._build(
            "def run(source):\n    value = source\n    return value\n"
        )

        self.assertFalse(self._contains_native_syntax_object(flow))

    def _build(
        self,
        source: str,
    ) -> tuple[FileSnapshot, ProjectModule, ModuleCFG, ModuleDataFlow]:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        snapshot, module = self._snapshot_and_module(directory.name, source)
        graph = build_module_cfg(
            snapshot,
            module,
            LanguageId.PYTHON,
            PythonCFGBuilderPlugin(),
        )
        flow = build_module_data_flow(
            snapshot,
            module,
            graph,
            LanguageId.PYTHON,
            PythonDataFlowBuilderPlugin(),
        )
        return snapshot, module, graph, flow

    def _snapshot_and_module(
        self,
        directory: str,
        source: str,
    ) -> tuple[FileSnapshot, ProjectModule]:
        path = Path(directory, "sample.py")
        path.write_text(source, encoding="utf-8")
        snapshot = validate_file(path, directory)
        registry = create_language_registry((PythonLanguagePlugin(),))
        module = create_project_module(
            snapshot,
            "sample.py",
            LanguageId.PYTHON,
            registry,
        )
        return snapshot, module

    def _relation_name_kinds(
        self,
        snapshot: FileSnapshot,
        result: FunctionDataFlow,
    ) -> tuple[tuple[str, str], ...]:
        uses = {value.use_id: value for value in result.uses}
        definitions = {value.definition_id: value for value in result.definitions}
        return tuple(
            (
                self._text(snapshot, uses[value.use_id].span),
                definitions[value.definition_id].kind.value,
            )
            for value in result.reaching_definitions
        )

    def _definition(
        self,
        result: FunctionDataFlow,
        definition_id: str,
    ) -> VariableDefinition:
        return next(
            value
            for value in result.definitions
            if value.definition_id == definition_id
        )

    def _text(self, snapshot: FileSnapshot, span: SourceSpan) -> str:
        return snapshot.content[span.start_byte : span.end_byte].decode("utf-8")

    def _contains_native_syntax_object(self, value: object) -> bool:
        if isinstance(value, (Node, Tree, TreeCursor)):
            return True
        if dataclasses.is_dataclass(value):
            return any(
                self._contains_native_syntax_object(getattr(value, field.name))
                for field in dataclasses.fields(value)
            )
        if isinstance(value, tuple):
            return any(
                self._contains_native_syntax_object(item)
                for item in cast(tuple[object, ...], value)
            )
        return False


if __name__ == "__main__":
    unittest.main()
