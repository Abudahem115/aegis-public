"""Closure tests for bounded policy-driven local taint analysis."""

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
    ModuleTaint,
    TaintCompleteness,
    TaintPolicy,
    analyze_module_taint,
    build_module_cfg,
    build_module_data_flow,
    validate_module_taint,
    validate_taint_policy,
)
from core_engine.verifiers.languages.python import (
    PythonCFGBuilderPlugin,
    PythonDataFlowBuilderPlugin,
    PythonTaintAnalyzerPlugin,
)


class _WrongLanguageTaintPlugin:
    language_id = cast(LanguageId, "not-python")

    def analyze_taint(self, *args: object) -> ModuleTaint:
        raise AssertionError("language mismatch must fail before plugin execution")


class _ExplodingTaintPlugin:
    language_id = LanguageId.PYTHON

    def analyze_taint(self, *args: object) -> ModuleTaint:
        raise RuntimeError("untrusted plugin failure")


class PythonTaintVerticalSliceTests(unittest.TestCase):
    def test_general_orchestrator_rejects_plugin_language_mismatch(self) -> None:
        snapshot, module, graph, flow, _ = self._build(
            "def run():\n    os.system(input())\n"
        )

        with self.assertRaises(VerifierContractError):
            analyze_module_taint(
                snapshot,
                module,
                graph,
                flow,
                LanguageId.PYTHON,
                self._policy(),
                _WrongLanguageTaintPlugin(),  # type: ignore[arg-type]
            )

    def test_unexpected_plugin_failure_becomes_typed_verifier_error(self) -> None:
        snapshot, module, graph, flow, _ = self._build(
            "def run():\n    os.system(input())\n"
        )

        with self.assertRaises(VerifierError):
            analyze_module_taint(
                snapshot,
                module,
                graph,
                flow,
                LanguageId.PYTHON,
                self._policy(),
                _ExplodingTaintPlugin(),  # type: ignore[arg-type]
            )

    def test_direct_assignment_reaches_configured_sink(self) -> None:
        _, module, graph, flow, taint = self._build(
            "def run():\n    value = input()\n    os.system(value)\n"
        )
        result = taint.functions[0]

        self.assertEqual("0.2.0", taint.taint_schema_version)
        self.assertIs(result.completeness, TaintCompleteness.COMPLETE)
        self.assertEqual(1, len(result.flows))
        self.assertEqual(("input",), result.flows[0].source_target_path)
        self.assertEqual(("os", "system"), result.flows[0].sink_target_path)
        self.assertEqual(1, len(result.flows[0].definition_chain))
        validate_module_taint(taint, module, graph, flow, self._policy())

    def test_multi_assignment_chain_is_preserved_as_evidence(self) -> None:
        _, _, _, _, taint = self._build(
            "def run():\n"
            "    first = input()\n"
            "    second = first\n"
            "    third = second\n"
            "    os.system(third)\n"
        )

        self.assertEqual(3, len(taint.functions[0].flows[0].definition_chain))

    def test_clean_reassignment_kills_the_earlier_source(self) -> None:
        _, _, _, _, taint = self._build(
            "def run():\n"
            "    value = input()\n"
            "    value = 'fixed'\n"
            "    os.system(value)\n"
        )

        self.assertEqual((), taint.functions[0].flows)
        self.assertIs(
            taint.functions[0].completeness,
            TaintCompleteness.COMPLETE,
        )

    def test_branch_merge_reports_only_the_possible_tainted_path(self) -> None:
        _, _, _, _, taint = self._build(
            "def run(flag):\n"
            "    if flag:\n"
            "        value = input()\n"
            "    else:\n"
            "        value = 'fixed'\n"
            "    os.system(value)\n"
        )

        self.assertEqual(1, len(taint.functions[0].flows))

    def test_nested_source_call_in_sink_argument_is_direct_flow(self) -> None:
        _, _, _, _, taint = self._build("def run():\n    os.system(input())\n")
        result = taint.functions[0]

        self.assertEqual(1, len(result.flows))
        self.assertEqual((), result.flows[0].definition_chain)

    def test_unreachable_direct_source_and_sink_do_not_create_a_flow(self) -> None:
        _, _, _, _, taint = self._build(
            "def run():\n    return\n    os.system(input())\n"
        )

        self.assertEqual((), taint.functions[0].flows)

    def test_non_sink_call_does_not_create_a_flow(self) -> None:
        _, _, _, _, taint = self._build(
            "def run():\n    value = input()\n    print(value)\n"
        )

        self.assertEqual((), taint.functions[0].flows)

    def test_source_policy_uses_exact_static_surface_path(self) -> None:
        _, _, _, _, taint = self._build(
            "def run():\n"
            "    reader = input\n"
            "    value = reader()\n"
            "    os.system(value)\n"
        )

        self.assertEqual((), taint.functions[0].flows)

    def test_unknown_transform_conservatively_preserves_possible_taint(self) -> None:
        _, _, _, _, taint = self._build(
            "def run():\n"
            "    value = input()\n"
            "    transformed = sanitize(value)\n"
            "    os.system(transformed)\n"
        )

        self.assertEqual(1, len(taint.functions[0].flows))
        self.assertEqual(
            2,
            len(taint.functions[0].flows[0].definition_chain),
        )

    def test_local_annotation_without_value_has_no_runtime_transfer(self) -> None:
        _, _, _, _, taint = self._build(
            "def run():\n    value: str\n    os.system('fixed')\n"
        )

        self.assertEqual((), taint.functions[0].flows)
        self.assertIs(
            taint.functions[0].completeness,
            TaintCompleteness.COMPLETE,
        )

    def test_partial_upstream_data_flow_is_not_analyzed_as_complete(self) -> None:
        # `else` is deliberate. try/except is modeled by the CFG now, so
        # this needs a clause that still is not, or it stops testing that
        # upstream partiality propagates and starts testing `try` itself.
        _, _, _, _, taint = self._build(
            "def run():\n"
            "    try:\n"
            "        value = input()\n"
            "    except Exception:\n"
            "        value = 'fixed'\n"
            "    else:\n"
            "        pass\n"
            "    os.system(value)\n"
        )
        result = taint.functions[0]

        self.assertIs(result.completeness, TaintCompleteness.PARTIAL)
        self.assertEqual((), result.flows)
        self.assertEqual(
            "upstream_data_flow_partial", result.unsupported[0].syntax_kind
        )

    def test_iteration_element_transfer_is_modeled(self) -> None:
        """A loop target is bound from the iterable, and taint follows it.

        This was `iteration_element_flow`, an explicit deferral emitted for
        every loop target in the function, and it made any function containing
        a `for` statement partial -- so nothing downstream could conclude on
        one. An element of a tainted iterable is tainted, which is the same
        rule a subscript of one gets.
        """

        _, _, _, _, taint = self._build(
            "def run():\n"
            "    items = input()\n"
            "    for item in items:\n"
            "        os.system(item)\n"
        )
        result = taint.functions[0]

        self.assertIs(result.completeness, TaintCompleteness.COMPLETE)
        self.assertEqual((), result.unsupported)
        self.assertEqual(1, len(result.flows))

    def test_same_inputs_produce_identical_immutable_results(self) -> None:
        source = "def run():\n    value = input()\n    os.system(value)\n"
        snapshot, module, graph, flow, first = self._build(source)
        second = analyze_module_taint(
            snapshot,
            module,
            graph,
            flow,
            LanguageId.PYTHON,
            self._policy(),
            PythonTaintAnalyzerPlugin(),
        )

        self.assertEqual(first, second)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            first.policy_id = "changed"  # type: ignore[misc]

    def test_policy_requires_explicit_ordered_bounded_targets(self) -> None:
        malformed = replace(
            self._policy(),
            source_call_targets=(("z",), ("a",)),
        )

        with self.assertRaises(VerifierContractError):
            validate_taint_policy(malformed)

    def test_malformed_policy_target_fails_without_sorting_crash(self) -> None:
        malformed = replace(
            self._policy(),
            source_call_targets=(cast(tuple[str, ...], ["input"]),),
        )

        with self.assertRaises(VerifierContractError):
            validate_taint_policy(malformed)

    def test_forged_upstream_provenance_is_rejected(self) -> None:
        snapshot, module, graph, flow, _ = self._build(
            "def run():\n    os.system(input())\n"
        )
        forged = replace(flow, source_sha256="0" * 64)

        with self.assertRaises(VerifierContractError):
            analyze_module_taint(
                snapshot,
                module,
                graph,
                forged,
                LanguageId.PYTHON,
                self._policy(),
                PythonTaintAnalyzerPlugin(),
            )

    def test_contract_rejects_endpoint_absent_from_parser_ir(self) -> None:
        _, module, graph, flow, taint = self._build(
            "def run():\n    os.system(input())\n"
        )
        original = taint.functions[0].flows[0]
        forged_flow = replace(
            original,
            source_span=replace(original.source_span, start_byte=0),
        )
        forged_function = replace(taint.functions[0], flows=(forged_flow,))
        forged = replace(taint, functions=(forged_function,))

        with self.assertRaises(VerifierContractError):
            validate_module_taint(forged, module, graph, flow, self._policy())

    def test_malformed_definition_chain_fails_without_hashing_crash(self) -> None:
        _, module, graph, flow, taint = self._build(
            "def run():\n    os.system(input())\n"
        )
        original = taint.functions[0].flows[0]
        malformed_flow = replace(
            original,
            definition_chain=cast(tuple[str, ...], ([],)),
        )
        malformed_function = replace(
            taint.functions[0],
            flows=(malformed_flow,),
        )
        malformed = replace(taint, functions=(malformed_function,))

        with self.assertRaises(VerifierContractError):
            validate_module_taint(
                malformed,
                module,
                graph,
                flow,
                self._policy(),
            )

    def test_worklist_budget_fails_with_typed_resource_error(self) -> None:
        with (
            self.assertRaises(VerifierResourceLimitError),
            patch(
                "core_engine.verifiers.languages.python."
                "solve_python_taint_definition_paths."
                "MAX_TAINT_WORKLIST_STEPS_PER_FUNCTION",
                0,
            ),
        ):
            self._build("def run():\n    value = input()\n    os.system(value)\n")

    def test_native_tree_sitter_objects_do_not_escape_taint(self) -> None:
        _, _, _, _, taint = self._build("def run():\n    os.system(input())\n")

        self.assertFalse(self._contains_native_syntax_object(taint))

    def _build(
        self,
        source: str,
    ) -> tuple[
        FileSnapshot,
        ProjectModule,
        ModuleCFG,
        ModuleDataFlow,
        ModuleTaint,
    ]:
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
        flow = build_module_data_flow(
            snapshot,
            module,
            graph,
            LanguageId.PYTHON,
            PythonDataFlowBuilderPlugin(),
        )
        taint = analyze_module_taint(
            snapshot,
            module,
            graph,
            flow,
            LanguageId.PYTHON,
            self._policy(),
            PythonTaintAnalyzerPlugin(),
        )
        return snapshot, module, graph, flow, taint

    def _policy(self) -> TaintPolicy:
        return TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="test.command-execution",
            policy_version="1.0.0",
            source_call_targets=(("input",),),
            sink_call_targets=(("os", "system"),),
        )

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
