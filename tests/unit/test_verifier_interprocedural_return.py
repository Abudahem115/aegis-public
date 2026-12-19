"""Deterministic unit tests for interprocedural return binding layer (M14)."""

import hashlib
import unittest
from dataclasses import replace

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import (
    CallGraph,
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
    InterproceduralReturnTaintCompleteness,
    InterproceduralTaintModuleInput,
    ProjectInterproceduralReturnTaint,
    ProjectReturnBindings,
    ReturnBindingCompleteness,
    TaintPolicy,
    analyze_module_taint,
    bridge_interprocedural_return_taint,
    build_module_cfg,
    build_module_data_flow,
    map_project_return_bindings,
    validate_project_interprocedural_return_taint,
    validate_project_return_bindings,
)
from core_engine.verifiers.languages.python import (
    PythonCFGBuilderPlugin,
    PythonDataFlowBuilderPlugin,
    PythonTaintAnalyzerPlugin,
)

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


class InterproceduralReturnTests(unittest.TestCase):
    """Verify neutral return binding extraction and provenance."""

    def test_same_file_single_return_binding(self) -> None:
        source = (
            "def read_command():\n"
            "    return input()\n\n"
            "def main():\n"
            "    command = read_command()\n"
        )
        bindings_result = self._build_bindings({"app": source})

        self.assertIs(
            bindings_result.completeness,
            ReturnBindingCompleteness.COMPLETE,
        )
        self.assertEqual(1, len(bindings_result.bindings))
        self.assertEqual(0, len(bindings_result.uncertainties))
        b = bindings_result.bindings[0]
        self.assertEqual(b.caller_module_id, "app")
        self.assertEqual(b.callee_module_id, "app")
        self.assertTrue(b.callee_definition_id.endswith("read_command"))
        self.assertTrue(b.caller_definition_id.endswith("main"))
        self.assertIsNotNone(b.returned_expression_span)
        self.assertIs(b.completeness, ReturnBindingCompleteness.COMPLETE)

    def test_cross_file_single_return_binding(self) -> None:
        sources = {
            "worker": ("def get_data():\n    return input()\n"),
            "app": (
                "from worker import get_data\n\ndef main():\n    data = get_data()\n"
            ),
        }
        bindings_result = self._build_bindings(sources)

        self.assertIs(
            bindings_result.completeness,
            ReturnBindingCompleteness.COMPLETE,
        )
        self.assertEqual(1, len(bindings_result.bindings))
        b = bindings_result.bindings[0]
        self.assertEqual(b.caller_module_id, "app")
        self.assertEqual(b.callee_module_id, "worker")
        self.assertTrue(b.callee_definition_id.endswith("get_data"))
        self.assertTrue(b.caller_definition_id.endswith("main"))

    def test_direct_nested_call_return_binding(self) -> None:
        source = (
            "import subprocess\n\n"
            "def read_command():\n"
            "    return input()\n\n"
            "def main():\n"
            "    subprocess.run(read_command(), shell=True)\n"
        )
        bindings_result = self._build_bindings({"app": source})

        self.assertIs(
            bindings_result.completeness,
            ReturnBindingCompleteness.COMPLETE,
        )
        self.assertEqual(1, len(bindings_result.bindings))
        b = bindings_result.bindings[0]
        self.assertTrue(b.callee_definition_id.endswith("read_command"))
        self.assertIsNotNone(b.caller_call_value_id)

    def test_unconsumed_return_binding_exists_structurally(self) -> None:
        source = (
            "def side_effect():\n    return 'val'\n\ndef main():\n    side_effect()\n"
        )
        bindings_result = self._build_bindings({"app": source})

        self.assertEqual(1, len(bindings_result.bindings))
        self.assertIs(
            bindings_result.completeness,
            ReturnBindingCompleteness.COMPLETE,
        )

    def test_multiple_conditional_returns_are_not_merged(self) -> None:
        source = (
            "def choose(flag):\n"
            "    if flag:\n"
            "        return input()\n"
            "    return 'fixed'\n\n"
            "def main():\n"
            "    x = choose(True)\n"
        )
        bindings_result = self._build_bindings({"app": source})

        self.assertEqual(2, len(bindings_result.bindings))
        self.assertIs(
            bindings_result.completeness,
            ReturnBindingCompleteness.COMPLETE,
        )
        return_site_ids = {b.return_site_id for b in bindings_result.bindings}
        self.assertEqual(2, len(return_site_ids))
        for b in bindings_result.bindings:
            self.assertTrue(b.caller_definition_id.endswith("main"))
            self.assertTrue(b.callee_definition_id.endswith("choose"))

    def test_bare_return_has_none_expression_span(self) -> None:
        source = (
            "def early_exit(flag):\n"
            "    if flag:\n"
            "        return\n"
            "    return 'work'\n\n"
            "def main():\n"
            "    early_exit(False)\n"
        )
        bindings_result = self._build_bindings({"app": source})

        self.assertEqual(2, len(bindings_result.bindings))
        expr_spans = [b.returned_expression_span for b in bindings_result.bindings]
        self.assertIn(None, expr_spans)
        self.assertTrue(any(s is not None for s in expr_spans))

    def test_try_finally_enclosed_return_produces_partial(self) -> None:
        source = (
            "def protected():\n"
            "    try:\n"
            "        return input()\n"
            "    finally:\n"
            "        return 'fixed'\n\n"
            "def main():\n"
            "    x = protected()\n"
        )
        bindings_result = self._build_bindings({"app": source})

        self.assertIs(
            bindings_result.completeness,
            ReturnBindingCompleteness.PARTIAL,
        )
        reasons = {u.reason for u in bindings_result.uncertainties}
        self.assertIn("EXCEPTION_FLOW_NOT_MODELED", reasons)

    def test_generator_return_produces_partial(self) -> None:
        source = "def gen():\n    yield 1\n    return 2\n\ndef main():\n    g = gen()\n"
        bindings_result = self._build_bindings({"app": source})

        self.assertIs(
            bindings_result.completeness,
            ReturnBindingCompleteness.PARTIAL,
        )
        reasons = {u.reason for u in bindings_result.uncertainties}
        self.assertIn("GENERATOR_RETURN_NOT_SUPPORTED", reasons)

    def test_forged_binding_id_is_rejected(self) -> None:
        source = (
            "def read_cmd():\n    return input()\n\ndef main():\n    x = read_cmd()\n"
        )
        inputs, graph = self._build_inputs({"app": source})
        result = map_project_return_bindings(inputs, graph, LanguageId.PYTHON)

        forged_binding = replace(result.bindings[0], binding_id="forged-id")
        forged_result = replace(result, bindings=(forged_binding,))
        with self.assertRaises(VerifierContractError):
            validate_project_return_bindings(forged_result, inputs, graph)

    def test_deterministic_return_bindings_identity(self) -> None:
        sources = {
            "worker": ("def produce():\n    return input()\n"),
            "app": ("from worker import produce\n\ndef main():\n    cmd = produce()\n"),
        }
        res_1 = self._build_bindings(sources)
        res_2 = self._build_bindings(sources)

        self.assertEqual(res_1.bindings_id, res_2.bindings_id)
        self.assertEqual(res_1.bindings[0].binding_id, res_2.bindings[0].binding_id)

    # -------------------------------------------------------------
    # M14.4 & M14.5: Return Taint Bridge tests
    # -------------------------------------------------------------

    def test_same_file_return_taint_propagation_to_sink(self) -> None:
        source = (
            "import subprocess\n\n"
            "def read_command():\n"
            "    return input()\n\n"
            "def main():\n"
            "    command = read_command()\n"
            "    subprocess.run(command, shell=True)\n"
        )
        taint_res = self._build_return_taint({"app": source})

        self.assertIs(
            taint_res.completeness,
            InterproceduralReturnTaintCompleteness.COMPLETE,
        )
        self.assertEqual(1, len(taint_res.seeds))
        self.assertEqual(1, len(taint_res.flows))
        flow = taint_res.flows[0]
        self.assertEqual(flow.caller_module_id, "app")
        self.assertEqual(flow.target_variable_name, "command")
        self.assertEqual(flow.sink_kind, "SINK")

    def test_nested_return_taint_propagation_to_sink(self) -> None:
        source = (
            "import subprocess\n\n"
            "def read_command():\n"
            "    return input()\n\n"
            "def main():\n"
            "    subprocess.run(read_command(), shell=True)\n"
        )
        taint_res = self._build_return_taint({"app": source})

        self.assertIs(
            taint_res.completeness,
            InterproceduralReturnTaintCompleteness.COMPLETE,
        )
        self.assertEqual(1, len(taint_res.seeds))
        self.assertEqual(1, len(taint_res.flows))
        flow = taint_res.flows[0]
        self.assertEqual(flow.caller_module_id, "app")
        self.assertIsNone(flow.target_variable_name)

    def test_cross_file_return_taint_propagation_to_sink(self) -> None:
        sources = {
            "worker": ("def get_data():\n    return input()\n"),
            "app": (
                "import subprocess\n"
                "from worker import get_data\n\n"
                "def main():\n"
                "    data = get_data()\n"
                "    subprocess.run(data, shell=True)\n"
            ),
        }
        taint_res = self._build_return_taint(sources)

        self.assertIs(
            taint_res.completeness,
            InterproceduralReturnTaintCompleteness.COMPLETE,
        )
        self.assertEqual(1, len(taint_res.seeds))
        self.assertEqual(1, len(taint_res.flows))
        flow = taint_res.flows[0]
        self.assertEqual(flow.caller_module_id, "app")
        self.assertEqual(flow.target_variable_name, "data")

    def test_untainted_callee_return_produces_no_seeds(self) -> None:
        source = (
            "import subprocess\n\n"
            "def read_command():\n"
            "    return 'fixed'\n\n"
            "def main():\n"
            "    command = read_command()\n"
            "    subprocess.run(command, shell=True)\n"
        )
        taint_res = self._build_return_taint({"app": source})

        self.assertEqual(0, len(taint_res.seeds))
        self.assertEqual(0, len(taint_res.flows))

    def test_ignored_return_produces_zero_caller_taint_flows(self) -> None:
        source = (
            "def read_command():\n"
            "    return input()\n\n"
            "def main():\n"
            "    read_command()\n"
            "    print('done')\n"
        )
        taint_res = self._build_return_taint({"app": source})

        self.assertEqual(1, len(taint_res.seeds))
        self.assertEqual(0, len(taint_res.flows))

    def test_multiple_conditional_returns_taint_propagation(self) -> None:
        source = (
            "import subprocess\n\n"
            "def choose(flag):\n"
            "    if flag:\n"
            "        return input()\n"
            "    return 'safe'\n\n"
            "def main():\n"
            "    command = choose(True)\n"
            "    subprocess.run(command, shell=True)\n"
        )
        taint_res = self._build_return_taint({"app": source})

        self.assertEqual(1, len(taint_res.seeds))
        self.assertEqual(1, len(taint_res.flows))

    def test_forged_return_taint_seed_rejected(self) -> None:
        source = (
            "import subprocess\n\n"
            "def read_command():\n"
            "    return input()\n\n"
            "def main():\n"
            "    command = read_command()\n"
            "    subprocess.run(command, shell=True)\n"
        )
        inputs, graph, bindings, policy = self._build_full_environment({"app": source})
        selected = tuple(b.binding_id for b in bindings.bindings)
        taint_res = bridge_interprocedural_return_taint(
            inputs,
            graph,
            bindings,
            selected,
            policy,
            LanguageId.PYTHON,
        )

        forged_seed = replace(taint_res.seeds[0], seed_id="forged-seed")
        forged_res = replace(taint_res, seeds=(forged_seed,))
        neutral_inputs = tuple(val.module_input for val in inputs)
        with self.assertRaises(VerifierContractError):
            validate_project_interprocedural_return_taint(
                forged_res,
                neutral_inputs,
                graph,
                policy,
            )

    def test_return_taint_deterministic_identity(self) -> None:
        sources = {
            "worker": ("def get_data():\n    return input()\n"),
            "app": (
                "import subprocess\n"
                "from worker import get_data\n\n"
                "def main():\n"
                "    data = get_data()\n"
                "    subprocess.run(data, shell=True)\n"
            ),
        }
        res_1 = self._build_return_taint(sources)
        res_2 = self._build_return_taint(sources)

        self.assertEqual(res_1.result_id, res_2.result_id)
        self.assertEqual(res_1.seeds[0].seed_id, res_2.seeds[0].seed_id)
        self.assertEqual(res_1.flows[0].flow_id, res_2.flows[0].flow_id)

    # -------------------------------------------------------------
    # Helper methods
    # -------------------------------------------------------------

    def _build_inputs(
        self,
        sources: dict[str, str],
    ) -> tuple[tuple[InterproceduralModuleInput, ...], CallGraph]:
        inputs: list[InterproceduralModuleInput] = []
        modules: list[ProjectModule] = []
        for module_id, source in sources.items():
            content = source.encode("utf-8")
            sha = hashlib.sha256(content).hexdigest()
            snapshot = FileSnapshot(
                path=f"C:\\validated\\{module_id.replace('.', '_')}.py",
                content=content,
                size_bytes=len(content),
                non_empty_line_count=sum(
                    bool(line.strip()) for line in content.splitlines()
                ),
                sha256=sha,
            )
            rel_path = f"{module_id}.py"
            mod = create_project_module(
                snapshot,
                rel_path,
                LanguageId.PYTHON,
                PYTHON_REGISTRY,
            )
            inputs.append(InterproceduralModuleInput(snapshot=snapshot, module=mod))
            modules.append(mod)
        graph = link_project_modules(tuple(modules), LanguageId.PYTHON, PYTHON_REGISTRY)
        return tuple(inputs), graph

    def _build_bindings(self, sources: dict[str, str]) -> ProjectReturnBindings:
        inputs, graph = self._build_inputs(sources)
        return map_project_return_bindings(inputs, graph, LanguageId.PYTHON)

    def _build_full_environment(
        self,
        sources: dict[str, str],
    ) -> tuple[
        tuple[InterproceduralTaintModuleInput, ...],
        CallGraph,
        ProjectReturnBindings,
        TaintPolicy,
    ]:
        policy = TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="test.return-taint-policy",
            policy_version="1.0.0",
            source_call_targets=(("input",),),
            sink_call_targets=(("subprocess", "run"),),
        )
        neutral_inputs: list[InterproceduralModuleInput] = []
        taint_inputs: list[InterproceduralTaintModuleInput] = []
        for module_id, source in sources.items():
            content = source.encode("utf-8")
            sha = hashlib.sha256(content).hexdigest()
            snapshot = FileSnapshot(
                path=f"C:\\validated\\{module_id.replace('.', '_')}.py",
                content=content,
                size_bytes=len(content),
                non_empty_line_count=sum(
                    bool(line.strip()) for line in content.splitlines()
                ),
                sha256=sha,
            )
            rel_path = f"{module_id}.py"
            module = create_project_module(
                snapshot,
                rel_path,
                LanguageId.PYTHON,
                PYTHON_REGISTRY,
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

        graph = link_project_modules(
            tuple(m.module for m in neutral_inputs),
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )
        bindings = map_project_return_bindings(
            tuple(neutral_inputs),
            graph,
            LanguageId.PYTHON,
        )
        return tuple(taint_inputs), graph, bindings, policy

    def _build_return_taint(
        self,
        sources: dict[str, str],
    ) -> ProjectInterproceduralReturnTaint:
        inputs, graph, bindings, policy = self._build_full_environment(sources)
        selected = tuple(b.binding_id for b in bindings.bindings)
        return bridge_interprocedural_return_taint(
            inputs,
            graph,
            bindings,
            selected,
            policy,
            LanguageId.PYTHON,
        )
