"""Milestone 13.3 tests for interprocedural process join."""

from __future__ import annotations

import dataclasses
import hashlib
import unittest
from dataclasses import replace
from typing import cast

from tree_sitter import Node, Tree, TreeCursor

from core_engine.exceptions import (
    VerifierContractError,
    VerifierResourceLimitError,
)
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
    InterproceduralModuleInput,
    InterproceduralProcessJoinCompleteness,
    InterproceduralTaintModuleInput,
    InterproceduralTaintUncertainty,
    ModuleProcessExecution,
    ProcessArgumentsShape,
    ProcessControlKind,
    ProcessExecutionContext,
    ProcessPlatformProfile,
    ProcessShellMode,
    ProjectInterproceduralTaint,
    TaintPolicy,
    analyze_module_process_execution,
    analyze_module_taint,
    analyze_project_interprocedural_taint,
    build_module_cfg,
    build_module_data_flow,
    build_project_interprocedural_flow,
    join_interprocedural_process,
    process_execution_context_for_platform_profile,
    validate_project_interprocedural_process_join_result,
)
from core_engine.verifiers.languages.python import (
    PythonCFGBuilderPlugin,
    PythonDataFlowBuilderPlugin,
    PythonInterproceduralFlowPlugin,
    PythonInterproceduralTaintBridgePlugin,
    PythonProcessExecutionAnalyzerPlugin,
    PythonTaintAnalyzerPlugin,
    python_subprocess_input_policy,
)

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


class InterproceduralProcessJoinTests(unittest.TestCase):
    def test_same_file_interprocedural_shell_command(self) -> None:
        taint_result, pe_tuple, graph, policy, context = self._build_pipeline(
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

        result = join_interprocedural_process(
            taint_result,
            pe_tuple,
            graph,
            policy,
            context,
            LanguageId.PYTHON,
        )

        self.assertIs(
            result.completeness,
            InterproceduralProcessJoinCompleteness.PARTIAL,
        )
        self.assertEqual(1, len(result.matches))
        self.assertEqual(1, len(result.evidence))
        match = result.matches[0]
        self.assertIs(match.control_kind, ProcessControlKind.SHELL_COMMAND)
        self.assertIs(match.shell_mode, ProcessShellMode.ENABLED)
        ev = result.evidence[0]
        self.assertIs(ev.control_kind, ProcessControlKind.SHELL_COMMAND)
        self.assertEqual(ev.caller_module_id, "app")
        self.assertEqual(ev.callee_module_id, "app")
        self.assertEqual(
            ev.upstream_taint_flow_id, taint_result.seeds[0].upstream_taint_flow_id
        )
        self.assertEqual(
            ev.interprocedural_taint_seed_id, taint_result.seeds[0].seed_id
        )
        self.assertEqual(
            ev.interprocedural_taint_flow_id, taint_result.flows[0].flow_id
        )
        self.assertFalse(self._contains_native_syntax(result))

    def test_cross_file_interprocedural_shell_command(self) -> None:
        taint_result, pe_tuple, graph, policy, context = self._build_pipeline(
            {
                "worker": (
                    "import subprocess\n\n"
                    "def run_cmd(command):\n"
                    "    subprocess.run(command, shell=True)\n"
                ),
                "app": (
                    "from worker import run_cmd\n\ndef main():\n    run_cmd(input())\n"
                ),
            }
        )

        result = join_interprocedural_process(
            taint_result,
            pe_tuple,
            graph,
            policy,
            context,
            LanguageId.PYTHON,
        )

        self.assertIs(
            result.completeness,
            InterproceduralProcessJoinCompleteness.PARTIAL,
        )
        self.assertEqual(1, len(result.matches))
        self.assertEqual(1, len(result.evidence))
        ev = result.evidence[0]
        self.assertEqual(ev.caller_module_id, "app")
        self.assertEqual(ev.callee_module_id, "worker")
        self.assertIs(ev.control_kind, ProcessControlKind.SHELL_COMMAND)
        self.assertEqual(
            ev.upstream_taint_flow_id, taint_result.seeds[0].upstream_taint_flow_id
        )

    def test_shell_false_sequence_executable_selection(self) -> None:
        taint_result, pe_tuple, graph, policy, context = self._build_pipeline(
            {
                "app": (
                    "import subprocess\n\n"
                    "def execute(prog):\n"
                    "    subprocess.run([prog], shell=False)\n\n"
                    "def main():\n"
                    "    execute(input())\n"
                )
            }
        )

        result = join_interprocedural_process(
            taint_result,
            pe_tuple,
            graph,
            policy,
            context,
            LanguageId.PYTHON,
        )

        self.assertIs(
            result.completeness,
            InterproceduralProcessJoinCompleteness.PARTIAL,
        )
        self.assertEqual(1, len(result.evidence))
        ev = result.evidence[0]
        self.assertIs(ev.control_kind, ProcessControlKind.EXECUTABLE_SELECTION)
        self.assertIs(ev.shell_mode, ProcessShellMode.DISABLED)
        self.assertIs(ev.arguments_shape, ProcessArgumentsShape.SEQUENCE)

    def test_shell_false_sequence_argument(self) -> None:
        taint_result, pe_tuple, graph, policy, context = self._build_pipeline(
            {
                "app": (
                    "import subprocess\n\n"
                    "def execute(user_arg):\n"
                    "    subprocess.run(['/usr/bin/tool', user_arg], shell=False)\n\n"
                    "def main():\n"
                    "    execute(input())\n"
                )
            }
        )

        result = join_interprocedural_process(
            taint_result,
            pe_tuple,
            graph,
            policy,
            context,
            LanguageId.PYTHON,
        )

        self.assertIs(
            result.completeness,
            InterproceduralProcessJoinCompleteness.COMPLETE,
        )
        self.assertEqual(1, len(result.evidence))
        ev = result.evidence[0]
        self.assertIs(ev.control_kind, ProcessControlKind.ARGUMENT)
        self.assertIs(ev.shell_mode, ProcessShellMode.DISABLED)

    def test_dynamic_shell_produces_unknown_and_partial(self) -> None:
        taint_result, pe_tuple, graph, policy, context = self._build_pipeline(
            {
                "app": (
                    "import subprocess\n\n"
                    "def execute(cmd, flag):\n"
                    "    subprocess.run(cmd, shell=flag)\n\n"
                    "def main():\n"
                    "    execute(input(), True)\n"
                )
            }
        )

        result = join_interprocedural_process(
            taint_result,
            pe_tuple,
            graph,
            policy,
            context,
            LanguageId.PYTHON,
        )

        self.assertIs(
            result.completeness,
            InterproceduralProcessJoinCompleteness.PARTIAL,
        )
        self.assertEqual(1, len(result.evidence))
        ev = result.evidence[0]
        self.assertIs(ev.control_kind, ProcessControlKind.UNKNOWN)
        self.assertIs(ev.shell_mode, ProcessShellMode.UNKNOWN)

    def test_process_invocation_not_matched(self) -> None:
        taint_result, pe_tuple, graph, policy, context = self._build_pipeline(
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
        # Empty the invocations to simulate an unmodeled sink in process execution
        empty_pe = replace(pe_tuple[0], invocations=())

        result = join_interprocedural_process(
            taint_result,
            (empty_pe,),
            graph,
            policy,
            context,
            LanguageId.PYTHON,
        )

        self.assertIs(
            result.completeness,
            InterproceduralProcessJoinCompleteness.PARTIAL,
        )
        self.assertEqual(0, len(result.evidence))
        self.assertEqual(1, len(result.uncertainties))
        self.assertEqual(
            result.uncertainties[0].reason,
            "PROCESS_INVOCATION_NOT_MATCHED",
        )

    def test_multiple_callers_isolated(self) -> None:
        taint_result, pe_tuple, graph, policy, context = self._build_pipeline(
            {
                "worker": (
                    "import subprocess\n\n"
                    "def run_cmd(command):\n"
                    "    subprocess.run(command, shell=True)\n"
                ),
                "caller_a": (
                    "from worker import run_cmd\n\n"
                    "def entry_a():\n"
                    "    run_cmd(input())\n"
                ),
                "caller_b": (
                    "from worker import run_cmd\n\n"
                    "def entry_b():\n"
                    "    run_cmd(input())\n"
                ),
            }
        )

        result = join_interprocedural_process(
            taint_result,
            pe_tuple,
            graph,
            policy,
            context,
            LanguageId.PYTHON,
        )

        self.assertIs(
            result.completeness,
            InterproceduralProcessJoinCompleteness.PARTIAL,
        )
        self.assertEqual(2, len(result.evidence))
        callers = {ev.caller_module_id for ev in result.evidence}
        self.assertEqual(callers, {"caller_a", "caller_b"})

    def test_forged_interprocedural_taint_result_id(self) -> None:
        taint_result, pe_tuple, graph, policy, context = self._build_pipeline(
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

        result = join_interprocedural_process(
            taint_result,
            pe_tuple,
            graph,
            policy,
            context,
            LanguageId.PYTHON,
        )

        forged = replace(result, interprocedural_taint_result_id="forged-id")
        with self.assertRaises(VerifierContractError):
            validate_project_interprocedural_process_join_result(
                forged,
                taint_result,
                pe_tuple,
                graph,
                policy,
                context,
            )

    def test_forged_upstream_taint_flow_id(self) -> None:
        taint_result, pe_tuple, graph, policy, context = self._build_pipeline(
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

        result = join_interprocedural_process(
            taint_result,
            pe_tuple,
            graph,
            policy,
            context,
            LanguageId.PYTHON,
        )

        forged_evidence = replace(
            result.evidence[0], upstream_taint_flow_id="forged-flow-id"
        )
        forged_result = replace(result, evidence=(forged_evidence,))
        with self.assertRaises(VerifierContractError):
            validate_project_interprocedural_process_join_result(
                forged_result,
                taint_result,
                pe_tuple,
                graph,
                policy,
                context,
            )

    def test_forged_match_id(self) -> None:
        taint_result, pe_tuple, graph, policy, context = self._build_pipeline(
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

        result = join_interprocedural_process(
            taint_result,
            pe_tuple,
            graph,
            policy,
            context,
            LanguageId.PYTHON,
        )

        forged_match = replace(result.matches[0], match_id="forged-match-id")
        forged_result = replace(result, matches=(forged_match,))
        with self.assertRaises(VerifierContractError):
            validate_project_interprocedural_process_join_result(
                forged_result,
                taint_result,
                pe_tuple,
                graph,
                policy,
                context,
            )

    def test_forged_evidence_id(self) -> None:
        taint_result, pe_tuple, graph, policy, context = self._build_pipeline(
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

        result = join_interprocedural_process(
            taint_result,
            pe_tuple,
            graph,
            policy,
            context,
            LanguageId.PYTHON,
        )

        forged_evidence = replace(result.evidence[0], evidence_id="forged-ev-id")
        forged_result = replace(result, evidence=(forged_evidence,))
        with self.assertRaises(VerifierContractError):
            validate_project_interprocedural_process_join_result(
                forged_result,
                taint_result,
                pe_tuple,
                graph,
                policy,
                context,
            )

    def test_deterministic_execution_identity(self) -> None:
        taint_result, pe_tuple, graph, policy, context = self._build_pipeline(
            {
                "worker": (
                    "import subprocess\n\n"
                    "def run_cmd(command):\n"
                    "    subprocess.run(command, shell=True)\n"
                ),
                "app": (
                    "from worker import run_cmd\n\ndef main():\n    run_cmd(input())\n"
                ),
            }
        )

        result_1 = join_interprocedural_process(
            taint_result,
            pe_tuple,
            graph,
            policy,
            context,
            LanguageId.PYTHON,
        )
        result_2 = join_interprocedural_process(
            taint_result,
            pe_tuple,
            graph,
            policy,
            context,
            LanguageId.PYTHON,
        )

        self.assertEqual(result_1.result_id, result_2.result_id)
        self.assertEqual(result_1.matches[0].match_id, result_2.matches[0].match_id)
        self.assertEqual(
            result_1.evidence[0].evidence_id, result_2.evidence[0].evidence_id
        )

    def test_resource_limit_module_budget_exceeded(self) -> None:
        taint_result, pe_tuple, graph, policy, context = self._build_pipeline(
            {
                "app": (
                    "import subprocess\n\n"
                    "def execute():\n"
                    "    subprocess.run(['/usr/bin/tool', 'safe_arg'], shell=False)\n\n"
                    "def main():\n"
                    "    execute()\n"
                )
            }
        )

        with self.assertRaises(VerifierResourceLimitError):
            join_interprocedural_process(
                taint_result,
                pe_tuple * 25_000,
                graph,
                policy,
                context,
                LanguageId.PYTHON,
            )

    def test_empty_flows_produces_empty_complete_result(self) -> None:
        taint_result, pe_tuple, graph, policy, context = self._build_pipeline(
            {
                "app": (
                    "import subprocess\n\n"
                    "def execute():\n"
                    "    subprocess.run(['/usr/bin/tool', 'safe_arg'], shell=False)\n\n"
                    "def main():\n"
                    "    execute()\n"
                )
            }
        )

        result = join_interprocedural_process(
            taint_result,
            pe_tuple,
            graph,
            policy,
            context,
            LanguageId.PYTHON,
        )

        self.assertIs(
            result.completeness,
            InterproceduralProcessJoinCompleteness.COMPLETE,
        )
        self.assertEqual(0, len(result.matches))
        self.assertEqual(0, len(result.evidence))
        self.assertEqual(0, len(result.uncertainties))

    def test_seedless_uncertainties_with_the_same_reason_are_not_collapsed(
        self,
    ) -> None:
        taint_result, pe_tuple, graph, policy, context = self._build_pipeline(
            {
                "app": (
                    "import subprocess\n\n"
                    "def execute():\n"
                    "    subprocess.run(['/usr/bin/tool', 'safe_arg'], shell=False)\n\n"
                    "def main():\n"
                    "    execute()\n"
                )
            }
        )
        # Two distinct M13.1 bindings that never reached a seed (seed_id is
        # None for both, matching how python_interprocedural_taint_bridge.py
        # reports a pre-seed binding uncertainty) sharing the same callee
        # module and reason -- the only fields the join result keeps for an
        # uncertainty besides its per-binding identity.
        uncertain_bindings = (
            InterproceduralTaintUncertainty(
                binding_id="binding:one",
                seed_id=None,
                call_edge_id="edge:one",
                caller_module_id="app",
                caller_definition_id="function:0:main",
                callee_module_id="app",
                callee_definition_id="function:0:execute",
                reason="python.no_reaching_source",
            ),
            InterproceduralTaintUncertainty(
                binding_id="binding:two",
                seed_id=None,
                call_edge_id="edge:two",
                caller_module_id="app",
                caller_definition_id="function:0:main",
                callee_module_id="app",
                callee_definition_id="function:0:execute",
                reason="python.no_reaching_source",
            ),
        )
        taint_result = dataclasses.replace(
            taint_result, uncertainties=uncertain_bindings
        )

        result = join_interprocedural_process(
            taint_result,
            pe_tuple,
            graph,
            policy,
            context,
            LanguageId.PYTHON,
        )

        self.assertEqual(2, len(result.uncertainties))
        flow_ids = {u.interprocedural_flow_id for u in result.uncertainties}
        self.assertEqual({"binding:one", "binding:two"}, flow_ids)

    def _build_pipeline(
        self,
        sources: dict[str, str],
        profile: ProcessPlatformProfile = ProcessPlatformProfile.POSIX,
    ) -> tuple[
        ProjectInterproceduralTaint,
        tuple[ModuleProcessExecution, ...],
        CallGraph,
        TaintPolicy,
        ProcessExecutionContext,
    ]:
        policy = TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="test.interprocedural.subprocess",
            policy_version="1.0.0",
            source_call_targets=(("input",),),
            sink_call_targets=(
                ("execute",),
                ("run_cmd",),
                ("subprocess", "Popen"),
                ("subprocess", "call"),
                ("subprocess", "check_call"),
                ("subprocess", "check_output"),
                ("subprocess", "run"),
            ),
        )
        context = process_execution_context_for_platform_profile(profile)
        neutral_inputs: list[InterproceduralModuleInput] = []
        taint_inputs: list[InterproceduralTaintModuleInput] = []
        pe_list: list[ModuleProcessExecution] = []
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
            subprocess_policy = python_subprocess_input_policy()
            subprocess_taint = analyze_module_taint(
                snapshot,
                module,
                cfg,
                data_flow,
                LanguageId.PYTHON,
                subprocess_policy,
                PythonTaintAnalyzerPlugin(),
            )
            pe = analyze_module_process_execution(
                snapshot,
                module,
                cfg,
                data_flow,
                subprocess_taint,
                subprocess_policy,
                context,
                LanguageId.PYTHON,
                PythonProcessExecutionAnalyzerPlugin(),
            )
            neutral_inputs.append(module_input)
            taint_inputs.append(
                InterproceduralTaintModuleInput(
                    module_input=module_input,
                    cfg=cfg,
                    data_flow=data_flow,
                    taint=taint,
                )
            )
            pe_list.append(pe)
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
        selected = tuple(sorted(value.binding_id for value in neutral.bindings))
        taint_result = analyze_project_interprocedural_taint(
            tuple(taint_inputs),
            graph,
            neutral,
            selected,
            policy,
            LanguageId.PYTHON,
            PythonInterproceduralTaintBridgePlugin(),
        )
        return taint_result, tuple(pe_list), graph, policy, context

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
