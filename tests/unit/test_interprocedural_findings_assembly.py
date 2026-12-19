"""Unit tests for interprocedural finding assembly (M13.3 Step 5B)."""

import hashlib
import unittest
from dataclasses import replace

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
from core_engine.verifiers.cfg import ModuleCFG
from core_engine.verifiers.contracts import SolverLimits, SolverResult
from core_engine.verifiers.data_flow import ModuleDataFlow
from core_engine.verifiers.interprocedural_constraints import (
    Z3InterproceduralSolverBackend,
    solve_interprocedural_candidate_path_constraint,
)
from core_engine.verifiers.interprocedural_findings import (
    create_interprocedural_candidate_finding,
    derive_interprocedural_candidate_violation_witness,
    interprocedural_candidate_finding_contract_error,
)
from core_engine.verifiers.interprocedural_multihop_process_evidence import (
    join_multi_hop_process_evidence,
)
from core_engine.verifiers.interprocedural_rules import (
    classify_interprocedural_cwe78,
    python_interprocedural_cwe78_shell_rule,
)
from core_engine.verifiers.interprocedural_violations import (
    Z3InterproceduralViolationSolverBackend,
    build_interprocedural_candidate_violation_constraint,
    solve_interprocedural_candidate_violation_constraint,
)
from core_engine.verifiers.languages.python import (
    PythonCFGBuilderPlugin,
    PythonDataFlowBuilderPlugin,
    PythonInterproceduralFlowPlugin,
    PythonInterproceduralTaintBridgePlugin,
    PythonProcessExecutionAnalyzerPlugin,
    PythonTaintAnalyzerPlugin,
    build_python_interprocedural_candidate_neutralization,
    build_python_interprocedural_candidate_path_constraint,
    python_subprocess_input_policy,
)
from core_engine.verifiers.neutralization import (
    ShellProfile,
    command_execution_context_for_shell_profile,
)
from core_engine.verifiers.process_execution import ModuleProcessExecution

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


def _snapshot(module_id: str, content: bytes) -> FileSnapshot:
    return FileSnapshot(
        path=f"C:\\validated\\{module_id.replace('.', '_')}.py",
        content=content,
        size_bytes=len(content),
        non_empty_line_count=sum(bool(line.strip()) for line in content.splitlines()),
        sha256=hashlib.sha256(content).hexdigest(),
    )


class InterproceduralFindingAssemblyTests(unittest.TestCase):
    """Real end-to-end verification for interprocedural finding assembly."""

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
    ) -> tuple[
        ProjectMultiHopTaint,
        tuple[ModuleProcessExecution, ...],
        dict[str, tuple[FileSnapshot, ProjectModule, ModuleCFG, ModuleDataFlow]],
    ]:
        """Build the pipeline and also keep each module's own snapshot/cfg/data_flow."""

        neutral_inputs: list[InterproceduralModuleInput] = []
        taint_inputs: list[InterproceduralTaintModuleInput] = []
        readiness_map: dict[str, ModuleSemanticReadiness] = {}
        process_executions: list[ModuleProcessExecution] = []
        modules: dict[str, ProjectModule] = {}
        module_context: dict[
            str, tuple[FileSnapshot, ProjectModule, ModuleCFG, ModuleDataFlow]
        ] = {}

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
            module_context[module_id] = (snapshot, module, cfg, data_flow)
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

        return multi_hop, tuple(process_executions), module_context

    def _first_candidate(self, code: str):
        multi_hop, process_executions, module_context = self._analyze_project(
            {"app": code}
        )
        join_result = join_multi_hop_process_evidence(multi_hop, process_executions)
        rule = python_interprocedural_cwe78_shell_rule()
        result = classify_interprocedural_cwe78(join_result, rule)
        self.assertEqual(len(result.candidates), 1)
        return result, result.candidates[0], module_context

    def _build_violation_constraint(self, code: str, shell_profile: ShellProfile):
        result, candidate, module_context = self._first_candidate(code)
        snapshot, module, cfg, data_flow = module_context["app"]
        context = command_execution_context_for_shell_profile(shell_profile)

        path_constraint = build_python_interprocedural_candidate_path_constraint(
            snapshot, module, cfg, data_flow, result, candidate
        )
        path_evaluation = solve_interprocedural_candidate_path_constraint(
            path_constraint,
            cfg,
            data_flow,
            result,
            candidate,
            SolverLimits(),
            Z3InterproceduralSolverBackend(),
        )
        neutralization_evaluation = (
            build_python_interprocedural_candidate_neutralization(
                snapshot, module, cfg, data_flow, result, candidate, context
            )
        )
        violation_constraint = build_interprocedural_candidate_violation_constraint(
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
            path_constraint,
            path_evaluation,
            neutralization_evaluation,
        )
        violation_evaluation = solve_interprocedural_candidate_violation_constraint(
            violation_constraint,
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
            SolverLimits(),
            Z3InterproceduralViolationSolverBackend(),
        )
        return (
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
            violation_constraint,
            violation_evaluation,
        )

    def test_unwrapped_seed_produces_eligible_finding(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        (
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
            constraint,
            evaluation,
        ) = self._build_violation_constraint(code, ShellProfile.POSIX_SH)
        self.assertIs(evaluation.solver_result, SolverResult.SAT)

        witness = derive_interprocedural_candidate_violation_witness(
            constraint, evaluation, module, cfg, data_flow, result, candidate, context
        )
        finding = create_interprocedural_candidate_finding(
            constraint,
            evaluation,
            witness,
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
        )

        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertEqual(finding.cwe_id, "CWE-78")
        self.assertEqual(
            finding.evidence.sink_definition_id,
            candidate.evidence.multi_hop_flow.sink_definition_id,
        )
        self.assertNotEqual(
            finding.evidence.source_definition_id, finding.evidence.sink_definition_id
        )
        self.assertEqual(
            finding.evidence.call_chain.chain_id,
            candidate.evidence.multi_hop_flow.call_chain.chain_id,
        )
        self.assertIsNone(
            interprocedural_candidate_finding_contract_error(
                finding,
                constraint,
                evaluation,
                witness,
                module,
                cfg,
                data_flow,
                result,
                candidate,
                context,
            )
        )

    def test_mixed_raw_and_quoted_seed_produces_eligible_finding(self) -> None:
        code = (
            "import shlex\n"
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(shlex.quote(cmd) + cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        (
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
            constraint,
            evaluation,
        ) = self._build_violation_constraint(code, ShellProfile.POSIX_SH)
        self.assertIs(evaluation.solver_result, SolverResult.SAT)

        witness = derive_interprocedural_candidate_violation_witness(
            constraint, evaluation, module, cfg, data_flow, result, candidate, context
        )
        finding = create_interprocedural_candidate_finding(
            constraint,
            evaluation,
            witness,
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
        )

        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertGreaterEqual(len(finding.evidence.neutralization_evidence), 1)

    def test_unsat_evaluation_produces_no_finding(self) -> None:
        code = (
            "import shlex\n"
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(shlex.quote(cmd), shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        (
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
            constraint,
            evaluation,
        ) = self._build_violation_constraint(code, ShellProfile.POSIX_SH)
        self.assertIs(evaluation.solver_result, SolverResult.UNSAT)

        finding = create_interprocedural_candidate_finding(
            constraint,
            evaluation,
            None,
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
        )
        self.assertIsNone(finding)

    def test_tampered_finding_id_is_rejected(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        (
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
            constraint,
            evaluation,
        ) = self._build_violation_constraint(code, ShellProfile.POSIX_SH)
        witness = derive_interprocedural_candidate_violation_witness(
            constraint, evaluation, module, cfg, data_flow, result, candidate, context
        )
        finding = create_interprocedural_candidate_finding(
            constraint,
            evaluation,
            witness,
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
        )
        assert finding is not None
        tampered = replace(finding, finding_id="finding:" + "0" * 64)

        error = interprocedural_candidate_finding_contract_error(
            tampered,
            constraint,
            evaluation,
            witness,
            module,
            cfg,
            data_flow,
            result,
            candidate,
            context,
        )
        self.assertIsNotNone(error)


if __name__ == "__main__":
    unittest.main()
