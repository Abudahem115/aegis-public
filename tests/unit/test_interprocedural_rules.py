"""Unit tests for interprocedural CWE-78 pre-solver rule classification (M13.3 Step 1)."""

import hashlib
import unittest
from dataclasses import replace

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    create_project_module,
    link_project_modules,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers import (
    InterproceduralModuleInput,
    InterproceduralTaintModuleInput,
    ModuleSemanticReadiness,
    ProcessPlatformProfile,
    ProjectMultiHopTaint,
    TaintPolicy,
    analyze_module_process_execution,
    analyze_module_semantic_readiness,
    analyze_module_taint,
    analyze_project_interprocedural_taint,
    analyze_project_multi_hop_taint,
    bridge_interprocedural_return_taint,
    build_module_cfg,
    build_module_data_flow,
    build_project_interprocedural_flow,
    map_project_return_bindings,
    process_execution_context_for_platform_profile,
)
from core_engine.verifiers.interprocedural_multihop_process_evidence import (
    join_multi_hop_process_evidence,
)
from core_engine.verifiers.interprocedural_rules import (
    InterproceduralRuleExclusionReason,
    classify_interprocedural_cwe78,
    python_interprocedural_cwe78_shell_rule,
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
from core_engine.verifiers.process_execution import ModuleProcessExecution
from core_engine.verifiers.rules import TaintRuleDefinition

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


def _snapshot(module_id: str, content: bytes) -> FileSnapshot:
    return FileSnapshot(
        path=f"C:\\validated\\{module_id.replace('.', '_')}.py",
        content=content,
        size_bytes=len(content),
        non_empty_line_count=sum(bool(line.strip()) for line in content.splitlines()),
        sha256=hashlib.sha256(content).hexdigest(),
    )


class InterproceduralRuleClassificationTests(unittest.TestCase):
    """Real end-to-end verification for classify_interprocedural_cwe78."""

    def setUp(self) -> None:
        self.policy = TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="TEST-POLICY",
            policy_version="0.1.0",
            source_call_targets=(
                ("builtins", "input"),
                ("input",),
            ),
            sink_call_targets=(
                ("os", "system"),
                ("subprocess", "run"),
            ),
        )

    def _analyze_project(
        self, sources: dict[str, str]
    ) -> tuple[ProjectMultiHopTaint, tuple[ModuleProcessExecution, ...]]:
        """Build the pipeline through ProjectMultiHopTaint and ModuleProcessExecution only."""

        neutral_inputs: list[InterproceduralModuleInput] = []
        taint_inputs: list[InterproceduralTaintModuleInput] = []
        readiness_map: dict[str, ModuleSemanticReadiness] = {}
        process_executions: list[ModuleProcessExecution] = []
        modules: dict[str, ProjectModule] = {}

        for module_id, source in sources.items():
            content = source.encode("utf-8")
            snapshot = _snapshot(module_id, content)
            module = create_project_module(
                snapshot, f"{module_id}.py", LanguageId.PYTHON, PYTHON_REGISTRY
            )
            modules[module_id] = module

            cfg = build_module_cfg(
                snapshot, module, LanguageId.PYTHON, PythonCFGBuilderPlugin()
            )
            data_flow = build_module_data_flow(
                snapshot, module, cfg, LanguageId.PYTHON, PythonDataFlowBuilderPlugin()
            )
            taint = analyze_module_taint(
                snapshot,
                module,
                cfg,
                data_flow,
                LanguageId.PYTHON,
                self.policy,
                PythonTaintAnalyzerPlugin(),
            )
            read = analyze_module_semantic_readiness(
                snapshot, module, LanguageId.PYTHON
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
            context = process_execution_context_for_platform_profile(
                ProcessPlatformProfile.POSIX
            )
            proc = analyze_module_process_execution(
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

            mod_input = InterproceduralModuleInput(snapshot=snapshot, module=module)
            neutral_inputs.append(mod_input)
            taint_inputs.append(
                InterproceduralTaintModuleInput(
                    module_input=mod_input, cfg=cfg, data_flow=data_flow, taint=taint
                )
            )
            readiness_map[module_id] = read
            process_executions.append(proc)

        graph = link_project_modules(
            tuple(modules.values()), LanguageId.PYTHON, PYTHON_REGISTRY
        )
        neutral_tuple = tuple(neutral_inputs)
        taint_tuple = tuple(taint_inputs)

        flows = build_project_interprocedural_flow(
            neutral_tuple, graph, LanguageId.PYTHON, PythonInterproceduralFlowPlugin()
        )
        from core_engine.verifiers.interprocedural import call_edge_id

        source_sha256_by_module_id = {
            value.module_input.module.module_id: value.module_input.snapshot.sha256
            for value in taint_tuple
        }
        edge_by_id = {
            call_edge_id(edge, source_sha256_by_module_id): edge for edge in graph.edges
        }
        sink_targets = frozenset(self.policy.sink_call_targets)
        selected_binding_ids = tuple(
            sorted(
                set(
                    b.binding_id
                    for b in flows.bindings
                    if edge_by_id.get(b.call_edge_id) is not None
                    and edge_by_id[b.call_edge_id].call.target_path in sink_targets
                )
            )
        )
        caller_taint = analyze_project_interprocedural_taint(
            taint_tuple,
            graph,
            flows,
            selected_binding_ids,
            self.policy,
            LanguageId.PYTHON,
            PythonInterproceduralTaintBridgePlugin(),
        )
        return_bindings = map_project_return_bindings(
            neutral_tuple, graph, LanguageId.PYTHON
        )
        selected_return_ids = tuple(b.binding_id for b in return_bindings.bindings)
        return_taint = bridge_interprocedural_return_taint(
            taint_tuple,
            graph,
            return_bindings,
            selected_return_ids,
            self.policy,
            LanguageId.PYTHON,
        )

        multi_hop = analyze_project_multi_hop_taint(
            inputs=taint_tuple,
            caller_taint=caller_taint,
            return_bindings=return_bindings,
            return_taint=return_taint,
            interprocedural_flows=flows,
            readiness_map=readiness_map,
            language_id=LanguageId.PYTHON,
            policy=self.policy,
        )

        return multi_hop, tuple(process_executions)

    def test_shell_command_scenario_produces_one_candidate(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        join_result = join_multi_hop_process_evidence(multi_hop, process_executions)
        rule = python_interprocedural_cwe78_shell_rule()

        result = classify_interprocedural_cwe78(join_result, rule)

        self.assertEqual(len(result.candidates), 1)
        candidate = result.candidates[0]
        self.assertEqual(candidate.cwe_id, "CWE-78")
        self.assertTrue(
            candidate.evidence.multi_hop_flow.sink_definition_id.endswith(":target")
        )
        # Every join evidence record is accounted for exactly once.
        candidate_ids = {c.evidence.evidence_id for c in result.candidates}
        exclusion_ids = {e.evidence_id for e in result.exclusions}
        all_ids = {e.evidence_id for e in join_result.evidence}
        self.assertEqual(candidate_ids | exclusion_ids, all_ids)
        self.assertEqual(candidate_ids & exclusion_ids, set())

    def test_non_shell_scenario_produces_explicit_exclusion_not_silence(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(['ls', cmd], shell=False)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        join_result = join_multi_hop_process_evidence(multi_hop, process_executions)
        self.assertGreaterEqual(len(join_result.evidence), 1)
        rule = python_interprocedural_cwe78_shell_rule()

        result = classify_interprocedural_cwe78(join_result, rule)

        self.assertEqual(len(result.candidates), 0)
        self.assertGreaterEqual(len(result.exclusions), 1)
        self.assertTrue(
            all(
                e.reason
                is InterproceduralRuleExclusionReason.PROCESS_SHAPE_OUTSIDE_SUPPORTED_PROFILE
                for e in result.exclusions
            )
        )

    def test_execution_status_mirrors_join_completeness_not_uncertainties_alone(
        self,
    ) -> None:
        """flow COMPLETE + invocation naturally PARTIAL, zero join uncertainties."""

        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        join_result = join_multi_hop_process_evidence(multi_hop, process_executions)
        self.assertEqual(len(join_result.uncertainties), 0)
        from core_engine.verifiers.interprocedural_multihop_process_evidence import (
            MultiHopProcessJoinCompleteness,
        )

        self.assertIs(join_result.completeness, MultiHopProcessJoinCompleteness.PARTIAL)

        rule = python_interprocedural_cwe78_shell_rule()
        result = classify_interprocedural_cwe78(join_result, rule)

        from core_engine.verifiers.contracts import VerificationExecutionStatus

        self.assertIs(result.execution_status, VerificationExecutionStatus.PARTIAL)

    def test_spoofed_rule_id_only_is_rejected(self) -> None:
        """Same rule_id/rule_version as canonical, but tampered content."""

        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        join_result = join_multi_hop_process_evidence(multi_hop, process_executions)

        canonical = python_interprocedural_cwe78_shell_rule()
        spoofed = replace(canonical, cwe_id="CWE-1")

        with self.assertRaises(VerifierContractError):
            classify_interprocedural_cwe78(join_result, spoofed)

    def test_unrelated_rule_is_rejected(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        join_result = join_multi_hop_process_evidence(multi_hop, process_executions)

        from core_engine.verifiers.rules.languages.python.python_cwe_78_os_system_rule import (
            python_cwe_78_os_system_rule,
        )

        unrelated_rule = python_cwe_78_os_system_rule()
        self.assertIsInstance(unrelated_rule, TaintRuleDefinition)

        with self.assertRaises(VerifierContractError):
            classify_interprocedural_cwe78(join_result, unrelated_rule)

    def test_explicit_sh_c_under_shell_false_is_deferred_not_candidate(self) -> None:
        """shell=False + explicit sh -c is a real shell shape but outside this
        profile's structural recognition (control_kinds can't see it either,
        per the interprocedural limitation) -- must be excluded, not silently
        skipped, and not mislabeled as a proven-safe classification."""

        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(['sh', '-c', cmd], shell=False)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        join_result = join_multi_hop_process_evidence(multi_hop, process_executions)
        self.assertGreaterEqual(len(join_result.evidence), 1)
        rule = python_interprocedural_cwe78_shell_rule()

        result = classify_interprocedural_cwe78(join_result, rule)

        self.assertEqual(len(result.candidates), 0)
        self.assertGreaterEqual(len(result.exclusions), 1)
        self.assertTrue(
            all(
                e.reason
                is InterproceduralRuleExclusionReason.PROCESS_SHAPE_OUTSIDE_SUPPORTED_PROFILE
                for e in result.exclusions
            )
        )

    def test_no_silent_drop_partition_invariant_holds_with_mixed_evidence(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def clean_target(cmd):\n"
            "    subprocess.run(['ls', cmd], shell=False)\n\n"
            "def entry(x):\n"
            "    target(x)\n"
            "    clean_target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        join_result = join_multi_hop_process_evidence(multi_hop, process_executions)
        self.assertGreaterEqual(len(join_result.evidence), 2)
        rule = python_interprocedural_cwe78_shell_rule()

        result = classify_interprocedural_cwe78(join_result, rule)

        candidate_ids = {c.evidence.evidence_id for c in result.candidates}
        exclusion_ids = {e.evidence_id for e in result.exclusions}
        all_ids = {e.evidence_id for e in join_result.evidence}
        self.assertEqual(candidate_ids | exclusion_ids, all_ids)
        self.assertEqual(candidate_ids & exclusion_ids, set())
        self.assertGreaterEqual(len(result.candidates), 1)
        self.assertGreaterEqual(len(result.exclusions), 1)


if __name__ == "__main__":
    unittest.main()
