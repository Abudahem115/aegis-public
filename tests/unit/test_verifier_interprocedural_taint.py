"""Milestone 13.2 tests for explicit one-hop seeded taint bridging."""

from __future__ import annotations

import dataclasses
import hashlib
import unittest
from dataclasses import replace
from typing import cast
from unittest.mock import patch

from tree_sitter import Node, Tree, TreeCursor

from core_engine.exceptions import VerifierContractError, VerifierResourceLimitError
from core_engine.parsers import (
    CallGraph,
    LanguageId,
    create_language_registry,
    create_project_module,
    link_project_modules,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers import (
    InterproceduralFlow,
    InterproceduralModuleInput,
    InterproceduralTaintCompleteness,
    InterproceduralTaintModuleInput,
    ProjectInterproceduralTaint,
    RuleCandidate,
    TaintPolicy,
    analyze_module_taint,
    analyze_project_interprocedural_taint,
    build_module_cfg,
    build_module_data_flow,
    build_project_interprocedural_flow,
    validate_project_interprocedural_taint,
)
from core_engine.verifiers.languages.python import (
    PythonCFGBuilderPlugin,
    PythonDataFlowBuilderPlugin,
    PythonInterproceduralFlowPlugin,
    PythonInterproceduralTaintBridgePlugin,
    PythonTaintAnalyzerPlugin,
)

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


class InterproceduralTaintBridgeTests(unittest.TestCase):
    def test_same_file_parameter_reaches_subprocess_sink(self) -> None:
        inputs, graph, neutral, policy = self._project(
            {
                "app": (
                    "import subprocess\n\n"
                    "def execute(command):\n"
                    "    subprocess.run(command, shell=True)\n\n"
                    "def main():\n"
                    "    execute(input())\n"
                )
            }
        )

        result = self._bridge(inputs, graph, neutral, policy)

        self.assertIs(
            result.completeness,
            InterproceduralTaintCompleteness.COMPLETE,
        )
        self.assertEqual(1, len(result.seeds))
        self.assertEqual(1, len(result.flows))
        self.assertEqual(("input",), result.seeds[0].source_target_path)
        self.assertEqual(("subprocess", "run"), result.flows[0].sink_target_path)
        self.assertEqual(
            result.seeds[0].parameter_definition_id,
            result.flows[0].callee_definition_chain[0],
        )
        self.assertEqual((), result.uncertainties)

    def test_cross_file_assignment_reuses_callee_data_flow(self) -> None:
        inputs, graph, neutral, policy = self._project(
            {
                "executor": (
                    "import subprocess\n\n"
                    "def execute(command):\n"
                    "    copied = command\n"
                    "    subprocess.run(copied, shell=True)\n"
                ),
                "main": (
                    "from executor import execute\n\n"
                    "def main():\n"
                    "    value = input()\n"
                    "    execute(value)\n"
                ),
            }
        )

        result = self._bridge(inputs, graph, neutral, policy)

        self.assertEqual(1, len(result.seeds))
        self.assertEqual(1, len(result.flows))
        self.assertEqual("main", result.seeds[0].caller_module_id)
        self.assertEqual("executor", result.seeds[0].callee_module_id)
        self.assertEqual(1, len(result.seeds[0].caller_definition_chain))
        self.assertEqual(2, len(result.flows[0].callee_definition_chain))

        reordered = self._bridge(
            tuple(reversed(inputs)),
            graph,
            neutral,
            policy,
        )
        self.assertEqual(result, reordered)

    def test_keyword_argument_uses_raw_call_index_without_changing_m13_1(self) -> None:
        inputs, graph, neutral, policy = self._project(
            {
                "app": (
                    "import subprocess\n\n"
                    "def execute(prefix, *, command):\n"
                    "    subprocess.run(command, shell=True)\n\n"
                    "def main():\n"
                    "    execute('fixed', command=input())\n"
                )
            }
        )
        command_binding = next(
            value for value in neutral.bindings if value.parameter_name == "command"
        )

        result = self._bridge(
            inputs,
            graph,
            neutral,
            policy,
            (command_binding.binding_id,),
        )

        self.assertEqual(1, len(result.seeds))
        self.assertEqual(1, result.seeds[0].caller_sink_argument_index)
        self.assertEqual("command", result.seeds[0].parameter_name)

    def test_clean_boundary_produces_no_seed_and_is_complete(self) -> None:
        inputs, graph, neutral, policy = self._project(
            {
                "app": (
                    "import subprocess\n\n"
                    "def execute(command):\n"
                    "    subprocess.run(command, shell=True)\n\n"
                    "def main():\n"
                    "    execute('fixed')\n"
                )
            }
        )

        result = self._bridge(inputs, graph, neutral, policy)

        self.assertEqual((), result.seeds)
        self.assertEqual((), result.flows)
        self.assertEqual((), result.uncertainties)
        self.assertIs(
            result.completeness,
            InterproceduralTaintCompleteness.COMPLETE,
        )

    def test_module_level_caller_is_partial_without_invented_taint_scope(self) -> None:
        inputs, graph, neutral, policy = self._project(
            {
                "app": (
                    "import subprocess\n\n"
                    "def execute(command):\n"
                    "    subprocess.run(command, shell=True)\n\n"
                    "execute(input())\n"
                )
            }
        )

        result = self._bridge(inputs, graph, neutral, policy)

        self.assertEqual((), result.seeds)
        self.assertEqual((), result.flows)
        self.assertIs(
            result.completeness,
            InterproceduralTaintCompleteness.PARTIAL,
        )
        self.assertEqual(
            ("python.module_level_caller_taint_unsupported",),
            tuple(value.reason for value in result.uncertainties),
        )

    def test_partial_caller_taint_does_not_create_seed(self) -> None:
        inputs, graph, neutral, policy = self._project(
            {
                "app": (
                    "import subprocess\n\n"
                    "def execute(command):\n"
                    "    subprocess.run(command, shell=True)\n\n"
                    "def main(values):\n"
                    "    try:\n"
                    "        pass\n"
                    "    except Exception:\n"
                    "        pass\n"
                    "    else:\n"
                    "        pass\n"
                    "    execute(input())\n"
                )
            }
        )

        result = self._bridge(inputs, graph, neutral, policy)

        self.assertEqual((), result.seeds)
        self.assertEqual((), result.flows)
        self.assertEqual(
            ("python.caller_function_taint_partial",),
            tuple(value.reason for value in result.uncertainties),
        )

    def test_partial_callee_taint_preserves_seed_but_emits_no_flow(self) -> None:
        inputs, graph, neutral, policy = self._project(
            {
                "app": (
                    "import subprocess\n\n"
                    "def execute(command, values):\n"
                    "    try:\n"
                    "        pass\n"
                    "    except Exception:\n"
                    "        pass\n"
                    "    else:\n"
                    "        pass\n"
                    "    subprocess.run(command, shell=True)\n\n"
                    "def main(values):\n"
                    "    execute(input(), values)\n"
                )
            }
        )
        command_binding = next(
            value for value in neutral.bindings if value.parameter_name == "command"
        )

        result = self._bridge(
            inputs,
            graph,
            neutral,
            policy,
            (command_binding.binding_id,),
        )

        self.assertEqual(1, len(result.seeds))
        self.assertEqual((), result.flows)
        self.assertEqual(
            ("python.callee_data_flow_partial",),
            tuple(value.reason for value in result.uncertainties),
        )

    def test_rejects_unselected_or_non_policy_boundary(self) -> None:
        inputs, graph, neutral, policy = self._project(
            {
                "app": (
                    "def execute(command):\n"
                    "    pass\n\n"
                    "def main():\n"
                    "    execute(input())\n"
                )
            }
        )
        wrong_policy = replace(
            policy,
            sink_call_targets=(("subprocess", "run"),),
        )

        with self.assertRaises(VerifierContractError):
            self._bridge(inputs, graph, neutral, wrong_policy)
        with self.assertRaises(VerifierContractError):
            self._bridge(
                inputs, graph, neutral, policy, ("argument-binding:" + "0" * 64,)
            )

    def test_rejects_forged_output_and_honors_seed_budget(self) -> None:
        inputs, graph, neutral, policy = self._project(
            {
                "app": (
                    "import subprocess\n\n"
                    "def execute(command):\n"
                    "    subprocess.run(command, shell=True)\n\n"
                    "def main():\n"
                    "    execute(input())\n"
                )
            }
        )
        result = self._bridge(inputs, graph, neutral, policy)
        forged_seed = replace(result.seeds[0], parameter_name="forged")
        forged = replace(result, seeds=(forged_seed,))

        with self.assertRaises(VerifierContractError):
            validate_project_interprocedural_taint(
                forged,
                inputs,
                graph,
                neutral,
                policy,
            )
        with (
            patch(
                "core_engine.verifiers.languages.python."
                "python_interprocedural_taint_bridge."
                "MAX_INTERPROCEDURAL_TAINT_SEEDS",
                0,
            ),
            self.assertRaises(VerifierResourceLimitError),
        ):
            self._bridge(inputs, graph, neutral, policy)

    def test_selected_call_argument_budget_is_rechecked_by_bridge(self) -> None:
        inputs, graph, neutral, policy = self._project(
            {
                "app": (
                    "import subprocess\n\n"
                    "def execute(command, option):\n"
                    "    subprocess.run(command, shell=True)\n\n"
                    "def main():\n"
                    "    execute(input(), 'fixed')\n"
                )
            }
        )
        command_binding = next(
            value for value in neutral.bindings if value.parameter_name == "command"
        )

        with (
            patch(
                "core_engine.verifiers.languages.python."
                "python_interprocedural_taint_bridge."
                "MAX_PYTHON_ARGUMENTS_PER_CALL",
                1,
            ),
            self.assertRaises(VerifierResourceLimitError),
        ):
            self._bridge(
                inputs,
                graph,
                neutral,
                policy,
                (command_binding.binding_id,),
            )

    def test_binding_selection_must_be_sorted_and_unique(self) -> None:
        inputs, graph, neutral, policy = self._project(
            {
                "app": (
                    "def execute(first, second):\n"
                    "    pass\n\n"
                    "def main():\n"
                    "    execute(input(), input())\n"
                )
            }
        )
        binding_ids = tuple(sorted(value.binding_id for value in neutral.bindings))

        with self.assertRaises(VerifierContractError):
            self._bridge(inputs, graph, neutral, policy, tuple(reversed(binding_ids)))
        with self.assertRaises(VerifierContractError):
            self._bridge(inputs, graph, neutral, policy, (binding_ids[0],) * 2)

    def test_public_result_has_no_candidate_cwe_or_native_syntax(self) -> None:
        inputs, graph, neutral, policy = self._project(
            {
                "app": (
                    "import subprocess\n\n"
                    "def execute(command):\n"
                    "    subprocess.run(command, shell=True)\n\n"
                    "def main():\n"
                    "    execute(input())\n"
                )
            }
        )

        result = self._bridge(inputs, graph, neutral, policy)

        result_fields = {field.name for field in dataclasses.fields(result)}
        self.assertTrue(
            {"candidate", "cwe_id", "process_execution", "call_chain"}.isdisjoint(
                result_fields
            )
        )
        self.assertNotIn(
            "call_chain",
            {field.name for field in dataclasses.fields(RuleCandidate)},
        )
        self.assertFalse(self._contains_native_syntax(result))

    def _project(
        self,
        sources: dict[str, str],
    ) -> tuple[
        tuple[InterproceduralTaintModuleInput, ...],
        CallGraph,
        InterproceduralFlow,
        TaintPolicy,
    ]:
        policy = TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="test.interprocedural-command",
            policy_version="1.0.0",
            source_call_targets=(("input",),),
            sink_call_targets=(("execute",), ("subprocess", "run")),
        )
        neutral_inputs: list[InterproceduralModuleInput] = []
        inputs: list[InterproceduralTaintModuleInput] = []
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
            module_input = InterproceduralModuleInput(
                snapshot=snapshot,
                module=module,
            )
            cfg = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            )
            data_flow = build_module_data_flow(
                snapshot,
                module,
                cfg,
                LanguageId.PYTHON,
                PythonDataFlowBuilderPlugin(),
            )
            taint = analyze_module_taint(
                snapshot,
                module,
                cfg,
                data_flow,
                LanguageId.PYTHON,
                policy,
                PythonTaintAnalyzerPlugin(),
            )
            neutral_inputs.append(module_input)
            inputs.append(
                InterproceduralTaintModuleInput(
                    module_input=module_input,
                    cfg=cfg,
                    data_flow=data_flow,
                    taint=taint,
                )
            )
        graph = link_project_modules(
            tuple(value.module for value in neutral_inputs),
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )
        neutral = build_project_interprocedural_flow(
            tuple(neutral_inputs),
            graph,
            LanguageId.PYTHON,
            PythonInterproceduralFlowPlugin(),
        )
        return tuple(inputs), graph, neutral, policy

    def _bridge(
        self,
        inputs: tuple[InterproceduralTaintModuleInput, ...],
        graph: CallGraph,
        neutral: InterproceduralFlow,
        policy: TaintPolicy,
        selected_binding_ids: tuple[str, ...] | None = None,
    ) -> ProjectInterproceduralTaint:
        selected = (
            tuple(sorted(value.binding_id for value in neutral.bindings))
            if selected_binding_ids is None
            else selected_binding_ids
        )
        return analyze_project_interprocedural_taint(
            inputs,
            graph,
            neutral,
            selected,
            policy,
            LanguageId.PYTHON,
            PythonInterproceduralTaintBridgePlugin(),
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
