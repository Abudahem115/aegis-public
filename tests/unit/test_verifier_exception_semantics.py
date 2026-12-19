"""Deterministic unit tests for exception semantic visibility (M16.1)."""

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
from core_engine.parsers.languages.python import (
    PythonLanguagePlugin,
)
from core_engine.validation import FileSnapshot
from core_engine.verifiers import (
    CFGCompleteness,
    DataFlowCompleteness,
    ExceptionBoundaryCompleteness,
    ExceptionConstructKind,
    ExceptionSemanticReason,
    InterproceduralModuleInput,
    InterproceduralTaintCompleteness,
    InterproceduralTaintModuleInput,
    ModuleExceptionSemantics,
    ReturnBindingCompleteness,
    TaintCompleteness,
    TaintPolicy,
    analyze_module_exception_semantics,
    analyze_module_taint,
    analyze_project_interprocedural_taint,
    build_module_cfg,
    build_module_data_flow,
    build_project_interprocedural_flow,
    map_project_return_bindings,
    validate_module_exception_semantics,
)
from core_engine.verifiers.languages.python import (
    PythonCFGBuilderPlugin,
    PythonDataFlowBuilderPlugin,
    PythonInterproceduralFlowPlugin,
    PythonInterproceduralTaintBridgePlugin,
    PythonTaintAnalyzerPlugin,
)

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


class ExceptionSemanticsTests(unittest.TestCase):
    """Verify exception semantic boundaries and fail-closed propagation."""

    def test_try_except_clause_boundary_detection(self) -> None:
        source = (
            "def handle():\n"
            "    try:\n"
            "        x = 1\n"
            "    except Exception:\n"
            "        x = 2\n"
        )
        mod_sem = self._build_exception_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            ExceptionBoundaryCompleteness.PARTIAL,
        )
        self.assertEqual(1, len(mod_sem.functions))
        fn_sem = mod_sem.functions[0]
        self.assertEqual(2, len(fn_sem.boundaries))

        try_b = next(
            b
            for b in fn_sem.boundaries
            if b.construct_kind is ExceptionConstructKind.TRY
        )
        except_b = next(
            b
            for b in fn_sem.boundaries
            if b.construct_kind is ExceptionConstructKind.EXCEPT
        )

        self.assertIsNone(try_b.owning_try_boundary_id)
        self.assertEqual(except_b.owning_try_boundary_id, try_b.boundary_id)
        self.assertTrue(try_b.affects_control_flow)
        self.assertTrue(except_b.affects_control_flow)
        self.assertIs(
            try_b.reason,
            ExceptionSemanticReason.EXCEPTION_FLOW_NOT_MODELED,
        )
        self.assertIs(
            except_b.reason,
            ExceptionSemanticReason.EXCEPTION_FLOW_NOT_MODELED,
        )

    def test_try_finally_clause_boundary_detection(self) -> None:
        source = (
            "def protect():\n"
            "    try:\n"
            "        return input()\n"
            "    finally:\n"
            "        return 'fixed'\n\n"
            "def main():\n"
            "    protect()\n"
        )
        mod_sem = self._build_exception_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            ExceptionBoundaryCompleteness.PARTIAL,
        )
        fn_sem = mod_sem.functions[0]
        self.assertEqual(2, len(fn_sem.boundaries))
        try_b = next(
            b
            for b in fn_sem.boundaries
            if b.construct_kind is ExceptionConstructKind.TRY
        )
        finally_b = next(
            b
            for b in fn_sem.boundaries
            if b.construct_kind is ExceptionConstructKind.FINALLY
        )
        self.assertEqual(finally_b.owning_try_boundary_id, try_b.boundary_id)

        # Integration consistency check with M14 Return Bindings
        inputs, graph = self._build_interprocedural_inputs({"app": source})
        bindings_res = map_project_return_bindings(
            inputs,
            graph,
            LanguageId.PYTHON,
        )
        self.assertIs(
            bindings_res.completeness,
            ReturnBindingCompleteness.PARTIAL,
        )
        self.assertTrue(
            any(
                u.reason == "EXCEPTION_FLOW_NOT_MODELED"
                for u in bindings_res.uncertainties
            )
        )

    def test_try_else_clause_boundary_detection(self) -> None:
        source = (
            "def full_try():\n"
            "    try:\n"
            "        x = 1\n"
            "    except ValueError:\n"
            "        x = 2\n"
            "    else:\n"
            "        x = 3\n"
            "    finally:\n"
            "        x = 4\n"
        )
        mod_sem = self._build_exception_semantics("app", source)
        fn_sem = mod_sem.functions[0]
        self.assertEqual(4, len(fn_sem.boundaries))

        kinds = {b.construct_kind for b in fn_sem.boundaries}
        self.assertEqual(
            {
                ExceptionConstructKind.TRY,
                ExceptionConstructKind.EXCEPT,
                ExceptionConstructKind.ELSE,
                ExceptionConstructKind.FINALLY,
            },
            kinds,
        )

        try_b = next(
            b
            for b in fn_sem.boundaries
            if b.construct_kind is ExceptionConstructKind.TRY
        )
        for b in fn_sem.boundaries:
            if b.construct_kind is not ExceptionConstructKind.TRY:
                self.assertEqual(b.owning_try_boundary_id, try_b.boundary_id)

    def test_raise_statement_boundary_detection(self) -> None:
        source = (
            "def check_positive(val):\n"
            "    if val < 0:\n"
            "        raise ValueError('negative')\n"
            "    return val\n"
        )
        mod_sem = self._build_exception_semantics("app", source)
        fn_sem = mod_sem.functions[0]
        self.assertEqual(1, len(fn_sem.boundaries))

        raise_b = fn_sem.boundaries[0]
        self.assertIs(raise_b.construct_kind, ExceptionConstructKind.RAISE)
        self.assertIsNone(raise_b.owning_try_boundary_id)
        self.assertTrue(raise_b.affects_control_flow)
        self.assertIs(
            raise_b.reason,
            ExceptionSemanticReason.EXCEPTION_FLOW_NOT_MODELED,
        )

    def test_nested_try_blocks_hierarchy(self) -> None:
        source = (
            "def nested():\n"
            "    try:\n"
            "        try:\n"
            "            x = 1\n"
            "        except ValueError:\n"
            "            x = 2\n"
            "    finally:\n"
            "        pass\n"
        )
        mod_sem = self._build_exception_semantics("app", source)
        fn_sem = mod_sem.functions[0]
        self.assertEqual(4, len(fn_sem.boundaries))

        try_boundaries = [
            b
            for b in fn_sem.boundaries
            if b.construct_kind is ExceptionConstructKind.TRY
        ]
        self.assertEqual(2, len(try_boundaries))

        # Outer try has larger byte span
        outer_try = min(try_boundaries, key=lambda b: b.span.start_byte)
        inner_try = max(try_boundaries, key=lambda b: b.span.start_byte)

        except_b = next(
            b
            for b in fn_sem.boundaries
            if b.construct_kind is ExceptionConstructKind.EXCEPT
        )
        finally_b = next(
            b
            for b in fn_sem.boundaries
            if b.construct_kind is ExceptionConstructKind.FINALLY
        )

        self.assertEqual(except_b.owning_try_boundary_id, inner_try.boundary_id)
        self.assertEqual(finally_b.owning_try_boundary_id, outer_try.boundary_id)

    def test_clean_function_has_complete_exception_semantics(self) -> None:
        source = "def add(a, b):\n    return a + b\n"
        mod_sem = self._build_exception_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            ExceptionBoundaryCompleteness.COMPLETE,
        )
        self.assertEqual(0, len(mod_sem.functions[0].boundaries))
        self.assertIs(
            mod_sem.functions[0].completeness,
            ExceptionBoundaryCompleteness.COMPLETE,
        )
        self.assertEqual(0, len(mod_sem.functions[0].uncertainty_reasons))

    def test_fail_closed_pipeline_propagation_from_try_block(self) -> None:
        # `else` is deliberate. try/except is modeled by the CFG now, so
        # this needs a clause that still is not, or it stops testing that
        # partiality propagates through all four layers and starts testing
        # `try` itself.
        source = (
            "import subprocess\n\n"
            "def execute_task():\n"
            "    try:\n"
            "        cmd = input()\n"
            "    except Exception:\n"
            "        cmd = 'safe'\n"
            "    else:\n"
            "        pass\n"
            "    subprocess.run(cmd, shell=True)\n"
        )
        content = source.encode("utf-8")
        sha = hashlib.sha256(content).hexdigest()
        snapshot = FileSnapshot(
            path="C:\\validated\\app.py",
            content=content,
            size_bytes=len(content),
            non_empty_line_count=sum(
                bool(line.strip()) for line in source.splitlines()
            ),
            sha256=sha,
        )
        module = create_project_module(
            snapshot,
            "app.py",
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )
        policy = TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="test.policy",
            policy_version="1.0.0",
            source_call_targets=(("input",),),
            sink_call_targets=(("subprocess", "run"),),
        )

        # 1. Exception semantics
        exc_sem = analyze_module_exception_semantics(
            snapshot,
            module,
            LanguageId.PYTHON,
        )
        self.assertIs(
            exc_sem.completeness,
            ExceptionBoundaryCompleteness.PARTIAL,
        )

        # 2. CFG inherits partiality
        cfg = build_module_cfg(
            snapshot,
            module,
            LanguageId.PYTHON,
            PythonCFGBuilderPlugin(),
        )
        self.assertIs(cfg.functions[0].completeness, CFGCompleteness.PARTIAL)
        self.assertTrue(
            any(
                u.syntax_kind == "try_statement_else_clause"
                for fn in cfg.functions
                for u in fn.unsupported
            )
        )

        # 3. Data Flow inherits partiality
        df = build_module_data_flow(
            snapshot,
            module,
            cfg,
            LanguageId.PYTHON,
            PythonDataFlowBuilderPlugin(),
        )
        self.assertIs(df.functions[0].completeness, DataFlowCompleteness.PARTIAL)

        # 4. Taint inherits partiality
        taint = analyze_module_taint(
            snapshot,
            module,
            cfg,
            df,
            LanguageId.PYTHON,
            policy,
            PythonTaintAnalyzerPlugin(),
        )
        self.assertIs(taint.functions[0].completeness, TaintCompleteness.PARTIAL)
        self.assertTrue(
            any(
                u.syntax_kind == "upstream_data_flow_partial"
                for fn in taint.functions
                for u in fn.unsupported
            )
        )

    def test_interprocedural_security_evidence_remains_partial_across_exception_boundary(
        self,
    ) -> None:
        sources = {
            # `else` is deliberate: it keeps the callee partial now that
            # try/except is modeled, so this still tests that a partial
            # callee holds the interprocedural result partial.
            "worker": (
                "import os\n\n"
                "def worker(x):\n"
                "    try:\n"
                "        os.system(x)\n"
                "    except Exception:\n"
                "        pass\n"
                "    else:\n"
                "        pass\n"
            ),
            "app": ("from worker import worker\n\ndef main():\n    worker(input())\n"),
        }
        policy = TaintPolicy(
            policy_schema_version="0.1.0",
            policy_id="test.policy",
            policy_version="1.0.0",
            source_call_targets=(("input",),),
            sink_call_targets=(("os", "system"), ("worker",)),
        )
        neutral_inputs: list[InterproceduralModuleInput] = []
        taint_inputs: list[InterproceduralTaintModuleInput] = []
        for mod_id, src in sources.items():
            content = src.encode("utf-8")
            sha = hashlib.sha256(content).hexdigest()
            snapshot = FileSnapshot(
                path=f"C:\\validated\\{mod_id}.py",
                content=content,
                size_bytes=len(content),
                non_empty_line_count=sum(
                    bool(line.strip()) for line in src.splitlines()
                ),
                sha256=sha,
            )
            module = create_project_module(
                snapshot,
                f"{mod_id}.py",
                LanguageId.PYTHON,
                PYTHON_REGISTRY,
            )
            cfg = build_module_cfg(
                snapshot,
                module,
                LanguageId.PYTHON,
                PythonCFGBuilderPlugin(),
            )
            df = build_module_data_flow(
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
                df,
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
                    data_flow=df,
                    taint=taint,
                )
            )

        graph = link_project_modules(
            tuple(m.module for m in neutral_inputs),
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )
        neutral_flow = build_project_interprocedural_flow(
            tuple(neutral_inputs),
            graph,
            LanguageId.PYTHON,
            PythonInterproceduralFlowPlugin(),
        )
        selected_bindings = tuple(b.binding_id for b in neutral_flow.bindings)
        interproc_taint = analyze_project_interprocedural_taint(
            tuple(taint_inputs),
            graph,
            neutral_flow,
            selected_bindings,
            policy,
            LanguageId.PYTHON,
            PythonInterproceduralTaintBridgePlugin(),
        )

        # Callee try block causes interprocedural taint to remain PARTIAL
        self.assertIs(
            interproc_taint.completeness,
            InterproceduralTaintCompleteness.PARTIAL,
        )
        self.assertTrue(
            any(
                "callee" in u.reason and "partial" in u.reason
                for u in interproc_taint.uncertainties
            )
        )

    def test_exception_boundary_limit_bounded_partial(self) -> None:
        # Create a function with 70 try statements (> 64 limit)
        lines = ["def massive_try():\n"]
        for i in range(70):
            lines.append(
                f"    try:\n        x{i} = {i}\n    except Exception:\n        x{i} = 0\n"
            )
        source = "".join(lines)

        mod_sem = self._build_exception_semantics("app", source)
        fn_sem = mod_sem.functions[0]

        # Should be bounded partial without raising VerifierContractError
        self.assertIs(
            fn_sem.completeness,
            ExceptionBoundaryCompleteness.PARTIAL,
        )
        self.assertIn(
            ExceptionSemanticReason.EXCEPTION_BOUNDARY_LIMIT_REACHED,
            fn_sem.uncertainty_reasons,
        )
        self.assertLessEqual(len(fn_sem.boundaries), 64)

    def test_forged_boundary_id_rejected(self) -> None:
        source = (
            "def handle():\n"
            "    try:\n"
            "        x = 1\n"
            "    except Exception:\n"
            "        x = 2\n"
        )
        mod_sem = self._build_exception_semantics("app", source)
        fn_sem = mod_sem.functions[0]

        forged_b = replace(fn_sem.boundaries[0], boundary_id="forged" * 12 + "1234")
        forged_fn = replace(fn_sem, boundaries=(forged_b, fn_sem.boundaries[1]))
        forged_mod = replace(mod_sem, functions=(forged_fn,))

        with self.assertRaises(VerifierContractError):
            validate_module_exception_semantics(
                forged_mod,
                mod_sem.module_id,
                mod_sem.source_sha256,
                LanguageId.PYTHON,
            )

    def test_deterministic_exception_semantics_identity(self) -> None:
        source = (
            "def handle():\n"
            "    try:\n"
            "        x = 1\n"
            "    except Exception:\n"
            "        x = 2\n"
        )
        res_1 = self._build_exception_semantics("app", source)
        res_2 = self._build_exception_semantics("app", source)

        self.assertEqual(res_1.result_id, res_2.result_id)
        self.assertEqual(
            res_1.functions[0].boundaries[0].boundary_id,
            res_2.functions[0].boundaries[0].boundary_id,
        )

    # -------------------------------------------------------------
    # Helper methods
    # -------------------------------------------------------------

    def _build_exception_semantics(
        self,
        module_id: str,
        source: str,
    ) -> ModuleExceptionSemantics:
        content = source.encode("utf-8")
        sha = hashlib.sha256(content).hexdigest()
        snapshot = FileSnapshot(
            path=f"C:\\validated\\{module_id}.py",
            content=content,
            size_bytes=len(content),
            non_empty_line_count=sum(
                bool(line.strip()) for line in source.splitlines()
            ),
            sha256=sha,
        )
        module = create_project_module(
            snapshot,
            f"{module_id}.py",
            LanguageId.PYTHON,
            PYTHON_REGISTRY,
        )
        return analyze_module_exception_semantics(
            snapshot,
            module,
            LanguageId.PYTHON,
        )

    def _build_interprocedural_inputs(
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
