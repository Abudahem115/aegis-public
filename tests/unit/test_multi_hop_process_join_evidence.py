"""Unit tests for the independent multi-hop process evidence join (Step 2)."""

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
from core_engine.verifiers.interprocedural_multihop import (
    multi_hop_flow_id,
    project_multi_hop_taint_id,
)
from core_engine.verifiers.interprocedural_multihop_process_evidence import (
    MultiHopProcessEvidenceCompleteness,
    MultiHopProcessJoinCompleteness,
    MultiHopProcessJoinUncertaintyReason,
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
from core_engine.verifiers.process_execution import (
    ModuleProcessExecution,
    module_process_execution_id,
    process_invocation_evaluation_id,
)

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


def _snapshot(module_id: str, content: bytes) -> FileSnapshot:
    return FileSnapshot(
        path=f"C:\\validated\\{module_id.replace('.', '_')}.py",
        content=content,
        size_bytes=len(content),
        non_empty_line_count=sum(bool(line.strip()) for line in content.splitlines()),
        sha256=hashlib.sha256(content).hexdigest(),
    )


class MultiHopProcessJoinEvidenceTests(unittest.TestCase):
    """Proof matrix for join_multi_hop_process_evidence, independent of the old adapter."""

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

    # -----------------------------------------------------------------
    # 1. Exact successful match
    # -----------------------------------------------------------------
    def test_exact_successful_match(self) -> None:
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

        self.assertEqual(len(result.evidence), 1)
        self.assertEqual(len(result.uncertainties), 0)

        evidence = result.evidence[0]
        owner = process_executions[0]
        self.assertEqual(evidence.process_module_id, owner.module_id)
        self.assertEqual(evidence.process_source_sha256, owner.source_sha256)
        self.assertEqual(evidence.process_context_sha256, owner.context_sha256)

        terminal_flow = next(
            f for f in multi_hop.flows if f.sink_definition_id.endswith(":target")
        )
        self.assertIs(evidence.multi_hop_flow, terminal_flow)
        matching_invocation = next(
            inv
            for inv in owner.invocations
            if inv.span.start_byte == terminal_flow.sink_span.start_byte
            and inv.span.end_byte == terminal_flow.sink_span.end_byte
        )
        self.assertIs(evidence.process_invocation, matching_invocation)

        from core_engine.verifiers.interprocedural_multihop_process_evidence import (
            multi_hop_process_evidence_contract_error,
        )

        self.assertIsNone(multi_hop_process_evidence_contract_error(evidence))

    # -----------------------------------------------------------------
    # 2. No matching invocation
    # -----------------------------------------------------------------
    def test_no_matching_invocation_yields_uncertainty(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, _ = self._analyze_project({"app": code})
        result = join_multi_hop_process_evidence(multi_hop, ())

        self.assertEqual(len(result.evidence), 0)
        self.assertEqual(len(result.uncertainties), 1)
        self.assertIs(
            result.uncertainties[0].reason,
            MultiHopProcessJoinUncertaintyReason.TERMINAL_PROCESS_NOT_MATCHED,
        )

    # -----------------------------------------------------------------
    # 3. Wrong module must not match
    # -----------------------------------------------------------------
    def test_wrong_module_does_not_match(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop_a, _ = self._analyze_project({"app": code})
        _, process_executions_b = self._analyze_project({"otherapp": code})

        result = join_multi_hop_process_evidence(multi_hop_a, process_executions_b)

        self.assertEqual(len(result.evidence), 0)
        self.assertEqual(len(result.uncertainties), 1)
        self.assertIs(
            result.uncertainties[0].reason,
            MultiHopProcessJoinUncertaintyReason.TERMINAL_PROCESS_NOT_MATCHED,
        )

    # -----------------------------------------------------------------
    # 6. Forged owner provenance -> VerifierContractError
    # -----------------------------------------------------------------
    def test_forged_owner_provenance_raises(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        forged_owner = replace(process_executions[0], source_sha256="0" * 64)

        with self.assertRaises(VerifierContractError):
            join_multi_hop_process_evidence(multi_hop, (forged_owner,))

    # -----------------------------------------------------------------
    # 7. Forged embedded invocation -> VerifierContractError
    # -----------------------------------------------------------------
    def test_forged_embedded_invocation_raises(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        owner = process_executions[0]
        forged_invocation = replace(owner.invocations[0], evaluation_id="0" * 64)
        forged_owner = replace(
            owner,
            invocations=(forged_invocation, *owner.invocations[1:]),
        )

        with self.assertRaises(VerifierContractError):
            join_multi_hop_process_evidence(multi_hop, (forged_owner,))

    # -----------------------------------------------------------------
    # 8. Ambiguous legitimate match
    # -----------------------------------------------------------------
    def test_ambiguous_match_yields_uncertainty(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        owner = process_executions[0]
        original_invocation = owner.invocations[0]

        # Construct a second, legitimately self-consistent invocation at the
        # exact same (module, definition, span) key -- not forged, since its
        # own digest is recomputed from its own (different) content. The
        # required "no_tracked_input_control" marker is preserved because
        # this invocation still carries no local taint evidence.
        variant_invocation = replace(
            original_invocation,
            reason_codes=tuple(
                sorted({*original_invocation.reason_codes, "synthetic_ambiguity_probe"})
            ),
        )
        variant_invocation = replace(
            variant_invocation,
            evaluation_id=process_invocation_evaluation_id(variant_invocation),
        )
        variant_owner = replace(owner, invocations=(variant_invocation,))
        variant_owner = replace(
            variant_owner, result_id=module_process_execution_id(variant_owner)
        )

        result = join_multi_hop_process_evidence(multi_hop, (owner, variant_owner))

        self.assertEqual(len(result.evidence), 0)
        self.assertEqual(len(result.uncertainties), 1)
        self.assertIs(
            result.uncertainties[0].reason,
            MultiHopProcessJoinUncertaintyReason.AMBIGUOUS_TERMINAL_PROCESS_MATCH,
        )

    def test_duplicate_identical_owner_is_not_ambiguous(self) -> None:
        """Passing the exact same owner twice collapses to one candidate, not ambiguity."""

        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        owner = process_executions[0]

        result = join_multi_hop_process_evidence(multi_hop, (owner, owner))

        self.assertEqual(len(result.evidence), 1)
        self.assertEqual(len(result.uncertainties), 0)

    # -----------------------------------------------------------------
    # 9, 10, 11. Completeness monotonic merge
    # -----------------------------------------------------------------
    def test_partial_process_invocation_keeps_evidence_partial(self) -> None:
        """Real scenario: interprocedural process classification is naturally PARTIAL."""

        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        terminal_flow = next(
            f for f in multi_hop.flows if f.sink_definition_id.endswith(":target")
        )
        self.assertIs(terminal_flow.completeness.value, "COMPLETE")

        result = join_multi_hop_process_evidence(multi_hop, process_executions)
        evidence = result.evidence[0]
        self.assertIs(
            evidence.process_invocation.completeness.value,
            "partial",
            "This test assumes the real subprocess.run(cmd, shell=True) "
            "classification is naturally partial; if this fails, the "
            "underlying M12 analyzer changed and the fixture should change too.",
        )
        self.assertIs(
            evidence.completeness, MultiHopProcessEvidenceCompleteness.PARTIAL
        )
        self.assertIs(result.completeness, MultiHopProcessJoinCompleteness.PARTIAL)

    def test_partial_flow_with_complete_invocation_keeps_evidence_partial(self) -> None:
        # ["ls", cmd] with shell=False is naturally COMPLETE (verified against
        # the real M12 analyzer): args_shape=sequence, exe_source=args_first_
        # element, exe_resolution=path_search_literal are all resolved, so no
        # invocation-side tampering is needed -- only the flow side is forced.
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(['ls', cmd], shell=False)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        terminal_flow = next(
            f for f in multi_hop.flows if f.sink_definition_id.endswith(":target")
        )
        owner = process_executions[0]
        real_invocation = next(
            inv
            for inv in owner.invocations
            if inv.span.start_byte == terminal_flow.sink_span.start_byte
        )
        self.assertIs(
            real_invocation.completeness.value,
            "complete",
            "This test assumes ['ls', cmd] with shell=False is naturally "
            "complete; if this fails, the underlying M12 analyzer changed "
            "and the fixture should change too.",
        )
        complete_owner = owner

        # Force the flow side to a self-consistent PARTIAL record.
        partial_flow = replace(
            terminal_flow,
            completeness=type(terminal_flow.completeness)("PARTIAL"),
            semantic_uncertainty_reasons=("synthetic_partial_probe",),
        )
        partial_flow = replace(
            partial_flow,
            flow_id=multi_hop_flow_id(
                partial_flow.source_module_id,
                partial_flow.source_definition_id,
                partial_flow.source_span,
                partial_flow.source_target_path,
                partial_flow.sink_module_id,
                partial_flow.sink_definition_id,
                partial_flow.sink_span,
                partial_flow.sink_target_path,
                partial_flow.sink_argument_index,
                partial_flow.terminal_seed_definition_ids,
                partial_flow.terminal_seed_spans,
                partial_flow.call_chain,
                partial_flow.completeness,
                partial_flow.intrinsic_uncertainty_reasons,
                partial_flow.semantic_uncertainty_reasons,
                partial_flow.evidence_chain,
            ),
        )

        # Recompute the whole project result around the modified flow so it
        # still passes validate_project_multi_hop_taint through the public API.
        partial_multi_hop = replace(
            multi_hop,
            flows=(partial_flow,),
            completeness=type(multi_hop.completeness)("PARTIAL"),
        )
        partial_multi_hop = replace(
            partial_multi_hop,
            result_id=project_multi_hop_taint_id(
                "0.1.0",
                partial_multi_hop.flows,
                partial_multi_hop.cycles,
                partial_multi_hop.completeness,
                partial_multi_hop.intrinsic_uncertainty_reasons,
                partial_multi_hop.semantic_uncertainty_reasons,
                partial_multi_hop.resource_policy_sha256,
            ),
        )

        result = join_multi_hop_process_evidence(partial_multi_hop, (complete_owner,))

        self.assertEqual(len(result.evidence), 1)
        evidence = result.evidence[0]
        self.assertIs(evidence.process_invocation.completeness.value, "complete")
        self.assertIs(
            evidence.completeness, MultiHopProcessEvidenceCompleteness.PARTIAL
        )

    def test_both_partial_keeps_evidence_partial(self) -> None:
        # exec() inside target makes both the multi-hop flow (semantic
        # readiness: DYNAMIC_CODE_EXECUTION) and the process invocation
        # (subprocess taint for this function becomes partial too) naturally
        # partial at once -- verified empirically, not asserted blindly.
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    exec('pass')\n"
            "    subprocess.run(['ls', cmd], shell=False)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        terminal_flow = next(
            f for f in multi_hop.flows if f.sink_definition_id.endswith(":target")
        )
        self.assertIs(terminal_flow.completeness.value, "PARTIAL")

        result = join_multi_hop_process_evidence(multi_hop, process_executions)
        evidence = result.evidence[0]
        self.assertIs(evidence.process_invocation.completeness.value, "partial")
        self.assertIs(
            evidence.completeness, MultiHopProcessEvidenceCompleteness.PARTIAL
        )

    # -----------------------------------------------------------------
    # 12, 13. Multiple flows, isolation, partial matching
    # -----------------------------------------------------------------
    def test_multiple_terminal_flows_are_isolated(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def second_target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n"
            "    second_target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        result = join_multi_hop_process_evidence(multi_hop, process_executions)

        self.assertEqual(len(result.evidence), 2)
        self.assertEqual(len(result.uncertainties), 0)
        sink_definitions = {
            e.multi_hop_flow.sink_definition_id for e in result.evidence
        }
        self.assertEqual(len(sink_definitions), 2)
        for evidence in result.evidence:
            self.assertEqual(
                evidence.multi_hop_flow.sink_span.start_byte,
                evidence.process_invocation.span.start_byte,
            )
            self.assertEqual(
                evidence.multi_hop_flow.sink_definition_id,
                evidence.process_invocation.function_definition_id,
            )

    def test_one_matched_one_unmatched_does_not_fail_whole_result(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def second_target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n"
            "    second_target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        owner = process_executions[0]
        target_flow = next(
            f for f in multi_hop.flows if f.sink_definition_id.endswith(":target")
        )
        # Drop the invocation matching "target" only; keep "second_target".
        remaining_invocations = tuple(
            inv
            for inv in owner.invocations
            if inv.span.start_byte != target_flow.sink_span.start_byte
        )
        partial_owner = replace(owner, invocations=remaining_invocations)
        partial_owner = replace(
            partial_owner, result_id=module_process_execution_id(partial_owner)
        )

        result = join_multi_hop_process_evidence(multi_hop, (partial_owner,))

        self.assertEqual(len(result.evidence), 1)
        self.assertEqual(len(result.uncertainties), 1)
        self.assertEqual(result.uncertainties[0].multi_hop_flow_id, target_flow.flow_id)
        self.assertIs(
            result.uncertainties[0].reason,
            MultiHopProcessJoinUncertaintyReason.TERMINAL_PROCESS_NOT_MATCHED,
        )

    # -----------------------------------------------------------------
    # 14, 15. Determinism and input-order independence
    # -----------------------------------------------------------------
    def test_deterministic_replay(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop1, process_executions1 = self._analyze_project({"app": code})
        multi_hop2, process_executions2 = self._analyze_project({"app": code})

        result1 = join_multi_hop_process_evidence(multi_hop1, process_executions1)
        result2 = join_multi_hop_process_evidence(multi_hop2, process_executions2)

        self.assertEqual(result1.result_id, result2.result_id)
        self.assertEqual(
            [e.evidence_id for e in result1.evidence],
            [e.evidence_id for e in result2.evidence],
        )
        self.assertEqual(
            [u.uncertainty_id for u in result1.uncertainties],
            [u.uncertainty_id for u in result2.uncertainties],
        )
        self.assertIs(result1.completeness, result2.completeness)

    def test_input_order_independence(self) -> None:
        code = (
            "import subprocess\n"
            "def target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def second_target(cmd):\n"
            "    subprocess.run(cmd, shell=True)\n\n"
            "def entry(x):\n"
            "    target(x)\n"
            "    second_target(x)\n\n"
            "entry(input())\n"
        )
        multi_hop, process_executions = self._analyze_project({"app": code})
        forward_result = join_multi_hop_process_evidence(multi_hop, process_executions)
        reversed_result = join_multi_hop_process_evidence(
            multi_hop, tuple(reversed(process_executions))
        )

        self.assertEqual(forward_result.result_id, reversed_result.result_id)
        # Flow-order independence is not separately testable through the
        # public API: ProjectMultiHopTaint.flows is itself contract-required
        # to already be canonically ordered (validate_project_multi_hop_taint
        # rejects otherwise), so upstream already guarantees it before this
        # bridge ever sees it.

    # -----------------------------------------------------------------
    # 16. Embedded-object identity preservation
    # -----------------------------------------------------------------
    def test_embedded_objects_are_not_rebuilt(self) -> None:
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
        evidence = result.evidence[0]

        original_flow = next(
            f for f in multi_hop.flows if f.flow_id == evidence.multi_hop_flow.flow_id
        )
        self.assertIs(evidence.multi_hop_flow, original_flow)

        original_invocation = next(
            inv
            for owner in process_executions
            for inv in owner.invocations
            if inv.evaluation_id == evidence.process_invocation.evaluation_id
        )
        self.assertIs(evidence.process_invocation, original_invocation)

    # -----------------------------------------------------------------
    # 17. No taint re-analysis (architectural check)
    # -----------------------------------------------------------------
    def test_bridge_does_not_import_analysis_engines(self) -> None:
        import inspect

        from core_engine.verifiers.interprocedural_multihop_process_evidence import (
            multi_hop_process_join_bridge,
        )

        source = inspect.getsource(multi_hop_process_join_bridge)
        forbidden = (
            "analyze_module_taint",
            "build_module_cfg",
            "build_module_data_flow",
            "PythonMultiHopEngine",
            "build_python_project_multi_hop_taint",
            "PythonInterproceduralTaintBridge",
            "PythonReturnTaintBridge",
        )
        for name in forbidden:
            self.assertNotIn(name, source, f"Bridge must not reference {name}.")

    # -----------------------------------------------------------------
    # 18. No security decision
    # -----------------------------------------------------------------
    def test_no_security_fields_on_new_contracts(self) -> None:
        from dataclasses import fields

        from core_engine.verifiers.interprocedural_multihop_process_evidence import (
            MultiHopProcessEvidence,
            MultiHopProcessJoinResult,
            MultiHopProcessJoinUncertainty,
        )

        forbidden_substrings = ("finding", "rule_candidate", "solver", "cwe", "verdict")
        for dataclass_type in (
            MultiHopProcessEvidence,
            MultiHopProcessJoinResult,
            MultiHopProcessJoinUncertainty,
        ):
            for field in fields(dataclass_type):
                lowered = field.name.lower()
                for forbidden in forbidden_substrings:
                    self.assertNotIn(
                        forbidden,
                        lowered,
                        f"{dataclass_type.__name__}.{field.name} looks like a "
                        f"security-decision field, which Step 2 must not have.",
                    )

    # -----------------------------------------------------------------
    # 19. Empty project
    # -----------------------------------------------------------------
    def test_empty_project_yields_empty_complete_result(self) -> None:
        code = "def clean():\n    pass\n"
        multi_hop, process_executions = self._analyze_project({"app": code})
        self.assertEqual(multi_hop.flows, ())

        result = join_multi_hop_process_evidence(multi_hop, process_executions)

        self.assertEqual(result.evidence, ())
        self.assertEqual(result.uncertainties, ())
        self.assertIs(result.completeness, MultiHopProcessJoinCompleteness.COMPLETE)


if __name__ == "__main__":
    unittest.main()
