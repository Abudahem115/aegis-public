"""Unit tests for bounded multi-hop interprocedural taint analysis (M15)."""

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
    MAX_CALL_CHAINS_PER_PROJECT,
    MAX_EDGES_VISITED_PER_PROJECT,
    MAX_INITIAL_SEEDS_PER_PROJECT,
    MAX_MULTI_HOP_STATES_PER_PROJECT,
    InterproceduralModuleInput,
    InterproceduralTaintModuleInput,
    ModuleSemanticReadiness,
    MultiHopCompleteness,
    MultiHopIntrinsicReason,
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
    validate_project_multi_hop_taint,
)
from core_engine.verifiers.interprocedural_multihop_process_evidence import (
    join_multi_hop_process_evidence,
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

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


class MultiHopInterproceduralTests(unittest.TestCase):
    """Test suite for bounded multi-hop interprocedural analysis."""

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
                ("a",),
                ("b",),
                ("c",),
                ("dispatch",),
                ("f",),
                ("normalize",),
                ("os", "system"),
                ("subprocess", "run"),
                ("target",),
            ),
        )

    def _snapshot(self, module_id: str, content: bytes) -> FileSnapshot:
        return FileSnapshot(
            path=f"C:\\validated\\{module_id.replace('.', '_')}.py",
            content=content,
            size_bytes=len(content),
            non_empty_line_count=sum(
                bool(line.strip()) for line in content.splitlines()
            ),
            sha256=hashlib.sha256(content).hexdigest(),
        )

    def _analyze_project(
        self, sources: dict[str, str]
    ) -> tuple[ProjectMultiHopTaint, tuple[ModuleProcessExecution, ...]]:
        """Helper to build all pipeline artifacts and run multi-hop analysis."""
        neutral_inputs: list[InterproceduralModuleInput] = []
        taint_inputs: list[InterproceduralTaintModuleInput] = []
        readiness_map: dict[str, ModuleSemanticReadiness] = {}
        process_executions: list[ModuleProcessExecution] = []
        snapshots: dict[str, FileSnapshot] = {}
        modules: dict[str, ProjectModule] = {}

        for module_id, source in sources.items():
            content = source.encode("utf-8")
            snapshot = self._snapshot(module_id, content)
            snapshots[module_id] = snapshot
            module = create_project_module(
                snapshot,
                f"{module_id}.py",
                LanguageId.PYTHON,
                PYTHON_REGISTRY,
            )
            modules[module_id] = module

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
                self.policy,
                PythonTaintAnalyzerPlugin(),
            )
            read = analyze_module_semantic_readiness(
                snapshot,
                module,
                LanguageId.PYTHON,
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
                ProcessPlatformProfile.POSIX,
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
                    module_input=mod_input,
                    cfg=cfg,
                    data_flow=data_flow,
                    taint=taint,
                )
            )
            readiness_map[module_id] = read
            process_executions.append(proc)

        graph = link_project_modules(
            tuple(modules.values()),
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )
        neutral_tuple = tuple(neutral_inputs)
        taint_tuple = tuple(taint_inputs)

        flows = build_project_interprocedural_flow(
            neutral_tuple,
            graph,
            LanguageId.PYTHON,
            PythonInterproceduralFlowPlugin(),
        )
        source_sha256_by_module_id = {
            value.module_input.module.module_id: value.module_input.snapshot.sha256
            for value in taint_tuple
        }
        from core_engine.verifiers.interprocedural import call_edge_id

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
            neutral_tuple,
            graph,
            LanguageId.PYTHON,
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

        self._caller_taint = caller_taint
        self._return_taint = return_taint
        self._flows = flows
        self._proc_executions = process_executions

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

    def test_forward_only_multi_hop_depth_2(self) -> None:
        code = (
            "import os\n"
            "def a(x):\n"
            "    b(x)\n\n"
            "def b(y):\n"
            "    c(y)\n\n"
            "def c(z):\n"
            "    os.system(z)\n\n"
            "a(input())\n"
        )
        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.COMPLETE)
        self.assertGreaterEqual(len(multi_hop.flows), 1)

        # Check call chain length
        chain = multi_hop.flows[0].call_chain
        self.assertGreaterEqual(chain.hop_count, 1)

    def test_return_only_multi_hop_depth_2(self) -> None:
        code = (
            "import os\n"
            "def c():\n"
            "    return input()\n\n"
            "def b():\n"
            "    return c()\n\n"
            "def a():\n"
            "    val = b()\n"
            "    os.system(val)\n"
        )
        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.COMPLETE)
        self.assertGreaterEqual(len(multi_hop.flows), 1)

    def test_mixed_direction_return_then_forward(self) -> None:
        code = (
            "import os\n"
            "def source():\n"
            "    return input()\n\n"
            "def normalize():\n"
            "    return source()\n\n"
            "def dispatch(cmd):\n"
            "    os.system(cmd)\n\n"
            "def run():\n"
            "    dispatch(normalize())\n"
        )
        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.COMPLETE)
        self.assertGreaterEqual(len(multi_hop.flows), 1)

    def test_direct_self_recursion_detected(self) -> None:
        code = "import os\ndef f(x):\n    f(x)\n    os.system(x)\n\nf(input())\n"
        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.PARTIAL)
        self.assertIn(
            MultiHopIntrinsicReason.RECURSION_DETECTED,
            multi_hop.intrinsic_uncertainty_reasons,
        )
        self.assertGreaterEqual(len(multi_hop.cycles), 1)
        self.assertTrue(multi_hop.cycles[0].is_direct_recursion)

    def test_semantic_uncertainty_reasons_propagated(self) -> None:
        code = (
            "import os\n"
            "def a(x):\n"
            "    b(x)\n\n"
            "def b(y):\n"
            "    exec(y)\n"
            "    c(y)\n\n"
            "def c(z):\n"
            "    os.system(z)\n\n"
            "a(input())\n"
        )
        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.PARTIAL)
        self.assertIn(
            "DYNAMIC_CODE_EXECUTION",
            multi_hop.semantic_uncertainty_reasons,
        )

    def test_terminal_process_join_adapter(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        result = join_multi_hop_process_evidence(multi_hop, process_executions)

        self.assertGreaterEqual(len(result.evidence), 1)
        matching = [
            value
            for value in result.evidence
            if value.multi_hop_flow.sink_definition_id.endswith(":target")
        ]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0].process_module_id, "app")

    def test_forged_multihop_flow_id_rejected(self) -> None:
        code = "import os\ndef a(x):\n    os.system(x)\n\na(input())\n"
        multi_hop, _ = self._analyze_project({"app": code})
        self.assertGreaterEqual(len(multi_hop.flows), 1)

        forged_flow = replace(
            multi_hop.flows[0],
            flow_id="0" * 64,
        )
        forged_result = replace(
            multi_hop,
            flows=(forged_flow,),
        )
        with self.assertRaises(VerifierContractError):
            validate_project_multi_hop_taint(forged_result)

    def test_forward_chain_reaches_sink_at_exact_depth_limit(self) -> None:
        """M15: a 3-hop chain (module -> a -> b -> c) is exactly at
        MAX_INTERPROCEDURAL_DEPTH and must still succeed -- the depth check
        only blocks a *fourth* hop, never the boundary hop itself."""

        code = (
            "import os\n"
            "def p3(x):\n"
            "    os.system(x)\n\n"
            "def p2(x):\n"
            "    p3(x)\n\n"
            "def p1(x):\n"
            "    p2(x)\n\n"
            "p1(input())\n"
        )
        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.COMPLETE)
        self.assertEqual(len(multi_hop.flows), 1)
        self.assertEqual(multi_hop.flows[0].call_chain.hop_count, 3)
        self.assertNotIn(
            MultiHopIntrinsicReason.INTERPROCEDURAL_DEPTH_LIMIT,
            multi_hop.intrinsic_uncertainty_reasons,
        )

    def test_forward_chain_blocked_at_depth_limit_plus_one(self) -> None:
        """M15: the sink is only reachable via a fourth hop (module -> a ->
        b -> c -> d); the engine must reject that hop, not silently follow
        it, and must produce zero flows for this project."""

        code = (
            "import os\n"
            "def p4(x):\n"
            "    os.system(x)\n\n"
            "def p3(x):\n"
            "    p4(x)\n\n"
            "def p2(x):\n"
            "    p3(x)\n\n"
            "def p1(x):\n"
            "    p2(x)\n\n"
            "p1(input())\n"
        )
        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.PARTIAL)
        self.assertIn(
            MultiHopIntrinsicReason.INTERPROCEDURAL_DEPTH_LIMIT,
            multi_hop.intrinsic_uncertainty_reasons,
        )
        self.assertEqual(len(multi_hop.flows), 0)

    def test_indirect_mutual_recursion_detected(self) -> None:
        """M15: a <-> b is a cycle across two functions, neither of which
        calls itself directly -- must be flagged as
        INTERPROCEDURAL_CYCLE_DETECTED, never RECURSION_DETECTED (that
        reason is reserved for direct self-recursion, already covered by
        test_direct_self_recursion_detected). The legitimate flow found
        before the cycle is re-entered must still be reported."""

        code = (
            "import os\n"
            "def m2(y):\n"
            "    m1(y)\n"
            "    os.system(y)\n\n"
            "def m1(x):\n"
            "    m2(x)\n\n"
            "m1(input())\n"
        )
        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.PARTIAL)
        self.assertEqual(len(multi_hop.flows), 1)
        self.assertIn(
            MultiHopIntrinsicReason.INTERPROCEDURAL_CYCLE_DETECTED,
            multi_hop.intrinsic_uncertainty_reasons,
        )
        self.assertNotIn(
            MultiHopIntrinsicReason.RECURSION_DETECTED,
            multi_hop.intrinsic_uncertainty_reasons,
        )
        self.assertGreaterEqual(len(multi_hop.cycles), 1)
        self.assertFalse(multi_hop.cycles[0].is_direct_recursion)

    def test_module_level_indirect_source_is_bootstrap_seeded(self) -> None:
        """VER-83: one direct module assignment must seed the callee."""

        code = (
            "import os\n"
            "def entry_fn(x):\n"
            "    os.system(x)\n\n"
            "val = input()\n"
            "entry_fn(val)\n"
        )
        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.COMPLETE)
        self.assertEqual(len(multi_hop.flows), 1)
        self.assertEqual(multi_hop.flows[0].source_target_path, ("input",))
        self.assertEqual(multi_hop.flows[0].call_chain.hop_count, 1)

    def test_module_level_alias_chain_is_bootstrap_seeded(self) -> None:
        """VER-83: bounded straight-line aliases preserve source provenance."""

        code = (
            "import os\n"
            "def entry_fn(x):\n"
            "    os.system(x)\n\n"
            "raw = input()\n"
            "val = raw\n"
            "entry_fn(val)\n"
        )
        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.COMPLETE)
        self.assertEqual(len(multi_hop.flows), 1)
        self.assertEqual(multi_hop.flows[0].source_target_path, ("input",))

    def test_ambiguous_module_level_source_fails_closed(self) -> None:
        """VER-83: branch-dependent module bindings must never look clean."""

        code = (
            "import os\n"
            "def entry_fn(x):\n"
            "    os.system(x)\n\n"
            "if condition:\n"
            "    val = input()\n"
            "else:\n"
            "    val = 'safe'\n"
            "entry_fn(val)\n"
        )
        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.PARTIAL)
        self.assertEqual(len(multi_hop.flows), 0)
        self.assertIn(
            MultiHopIntrinsicReason.MODULE_LEVEL_SOURCE_AMBIGUITY,
            multi_hop.intrinsic_uncertainty_reasons,
        )

    def test_same_branch_module_level_source_fails_closed(self) -> None:
        """VER-83: assignment and call in one branch remain fail-closed."""

        code = (
            "import os\n"
            "def entry_fn(x):\n"
            "    os.system(x)\n\n"
            "if condition:\n"
            "    val = input()\n"
            "    entry_fn(val)\n"
        )
        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.PARTIAL)
        self.assertEqual(len(multi_hop.flows), 0)
        self.assertIn(
            MultiHopIntrinsicReason.MODULE_LEVEL_SOURCE_AMBIGUITY,
            multi_hop.intrinsic_uncertainty_reasons,
        )

    def test_module_level_safe_reassignment_clears_source(self) -> None:
        """VER-83: a later straight-line assignment is the reaching value."""

        code = (
            "import os\n"
            "def entry_fn(x):\n"
            "    os.system(x)\n\n"
            "val = input()\n"
            "val = 'safe'\n"
            "entry_fn(val)\n"
        )
        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.COMPLETE)
        self.assertEqual(len(multi_hop.flows), 0)

    def test_module_level_source_expression_is_bootstrap_seeded(self) -> None:
        """VER-83: a source nested in one straight-line RHS remains tainted."""

        code = (
            "import os\n"
            "def entry_fn(x):\n"
            "    os.system(x)\n\n"
            "val = 'prefix:' + input()\n"
            "entry_fn(val)\n"
        )
        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.COMPLETE)
        self.assertEqual(len(multi_hop.flows), 1)
        self.assertEqual(multi_hop.flows[0].source_target_path, ("input",))

    def test_initial_seed_budget_exhausted(self) -> None:
        """M15: MAX_INITIAL_SEEDS_PER_PROJECT is declared but was never
        exercised by any prior test. One more module-level bootstrap seed
        than the budget allows must stop seed ingestion and mark the
        project PARTIAL with INTERPROCEDURAL_RESOURCE_LIMIT."""

        seed_count = MAX_INITIAL_SEEDS_PER_PROJECT + 1
        lines = ["import os"]
        for i in range(seed_count):
            lines.append(f"def f{i}(x):\n    pass\n")
        for i in range(seed_count):
            lines.append(f"f{i}(input())")
        code = "\n".join(lines) + "\n"

        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.PARTIAL)
        self.assertIn(
            MultiHopIntrinsicReason.INTERPROCEDURAL_RESOURCE_LIMIT,
            multi_hop.intrinsic_uncertainty_reasons,
        )

    def test_multi_hop_state_budget_exhausted(self) -> None:
        """M15: MAX_MULTI_HOP_STATES_PER_PROJECT is declared but was never
        exercised by any prior test. One tainted hub fanning out to more
        sink-free helpers than the state budget allows must stop worklist
        processing and mark the project PARTIAL with
        INTERPROCEDURAL_RESOURCE_LIMIT, isolated from the seed and edge
        budgets (only one seed is used; no cycle exists)."""

        fanout = MAX_MULTI_HOP_STATES_PER_PROJECT + 8
        lines = ["import os", "def hub(x):"]
        for i in range(fanout):
            lines.append(f"    g{i}(x)")
        for i in range(fanout):
            lines.append(f"def g{i}(x):\n    pass\n")
        lines.append("hub(input())")
        code = "\n".join(lines) + "\n"

        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.PARTIAL)
        self.assertIn(
            MultiHopIntrinsicReason.INTERPROCEDURAL_RESOURCE_LIMIT,
            multi_hop.intrinsic_uncertainty_reasons,
        )

    def test_edges_visited_budget_exhausted(self) -> None:
        """M15: MAX_EDGES_VISITED_PER_PROJECT is declared but was never
        exercised by any prior test. edges_visited increments for every
        outgoing binding considered, before the recursion check blocks it
        -- so a single self-recursive function with more call sites than
        the edge budget allows exhausts it without ever creating a second
        state, isolating this limit from the state budget."""

        call_count = MAX_EDGES_VISITED_PER_PROJECT + 8
        lines = ["import os", "def hub(x):"]
        for _ in range(call_count):
            lines.append("    hub(x)")
        lines.append("hub(input())")
        code = "\n".join(lines) + "\n"

        multi_hop, _ = self._analyze_project({"app": code})

        self.assertIs(multi_hop.completeness, MultiHopCompleteness.PARTIAL)
        self.assertIn(
            MultiHopIntrinsicReason.INTERPROCEDURAL_RESOURCE_LIMIT,
            multi_hop.intrinsic_uncertainty_reasons,
        )

    def test_call_chains_limit_exceeded_is_rejected(self) -> None:
        """M15: MAX_CALL_CHAINS_PER_PROJECT was declared and reported as a
        Finding analysis bound but never actually enforced anywhere --
        confirmed by grep before this fix. It is a result-shape invariant
        (mirroring MAX_EVIDENCE_RECORDS_PER_PROJECT on `flows` and
        MAX_CYCLE_RECORDS_PER_PROJECT on `cycles`), checked independently
        of either individual list length: 200 distinct-chain flows plus 100
        distinct-chain cycles both stay within their own list caps
        (256/128) while their union of 300 distinct chain identities
        exceeds MAX_CALL_CHAINS_PER_PROJECT (256)."""

        flow_code = "import os\ndef a(x):\n    os.system(x)\n\na(input())\n"
        flow_multi_hop, _ = self._analyze_project({"flowapp": flow_code})
        self.assertGreaterEqual(len(flow_multi_hop.flows), 1)
        base_flow = flow_multi_hop.flows[0]

        cycle_code = "import os\ndef f(x):\n    f(x)\n    os.system(x)\n\nf(input())\n"
        cycle_multi_hop, _ = self._analyze_project({"cycleapp": cycle_code})
        self.assertGreaterEqual(len(cycle_multi_hop.cycles), 1)
        base_cycle = cycle_multi_hop.cycles[0]

        inflated_flows = tuple(
            replace(
                base_flow,
                call_chain=replace(
                    base_flow.call_chain, chain_id=f"synthetic-flow-chain:{i}"
                ),
            )
            for i in range(200)
        )
        inflated_cycles = tuple(
            replace(
                base_cycle,
                call_chain=replace(
                    base_cycle.call_chain, chain_id=f"synthetic-cycle-chain:{i}"
                ),
            )
            for i in range(100)
        )
        self.assertGreater(
            len({f.call_chain.chain_id for f in inflated_flows})
            + len({c.call_chain.chain_id for c in inflated_cycles}),
            MAX_CALL_CHAINS_PER_PROJECT,
        )
        inflated_result = replace(
            flow_multi_hop, flows=inflated_flows, cycles=inflated_cycles
        )
        with self.assertRaises(VerifierContractError):
            validate_project_multi_hop_taint(inflated_result)


if __name__ == "__main__":
    unittest.main()
