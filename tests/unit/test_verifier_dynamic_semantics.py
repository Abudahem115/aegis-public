"""Deterministic unit tests for dynamic Python boundary visibility (M16.8)."""

import hashlib
import unittest
from dataclasses import replace

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import (
    LanguageId,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers import (
    DynamicBoundaryCompleteness,
    DynamicBoundaryKind,
    DynamicBoundaryReason,
    ModuleDynamicSemantics,
    analyze_module_dynamic_semantics,
    validate_module_dynamic_semantics,
)

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


class DynamicSemanticsTests(unittest.TestCase):
    """Verify dynamic reflection, execution, and unmodeled boundary visibility."""

    def test_dynamic_attribute_access_and_unresolved_method_dispatch(
        self,
    ) -> None:
        source = (
            "def dispatch(obj, data):\n"
            "    name = input()\n"
            "    handler = getattr(obj, name)\n"
            "    handler(data)\n"
        )
        mod_sem = self._build_dynamic_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            DynamicBoundaryCompleteness.PARTIAL,
        )
        self.assertEqual(1, len(mod_sem.functions))
        fn_sem = mod_sem.functions[0]
        self.assertEqual(2, len(fn_sem.boundaries))

        getattr_b = next(
            b
            for b in fn_sem.boundaries
            if b.kind is DynamicBoundaryKind.DYNAMIC_ATTRIBUTE_ACCESS
        )
        dispatch_b = next(
            b
            for b in fn_sem.boundaries
            if b.kind is DynamicBoundaryKind.UNRESOLVED_METHOD_DISPATCH
        )

        self.assertIs(
            getattr_b.reason,
            DynamicBoundaryReason.DYNAMIC_ATTRIBUTE_ACCESS,
        )
        self.assertIs(
            dispatch_b.reason,
            DynamicBoundaryReason.UNRESOLVED_METHOD_DISPATCH,
        )
        self.assertEqual(
            fn_sem.uncertainty_reasons,
            (
                DynamicBoundaryReason.DYNAMIC_ATTRIBUTE_ACCESS,
                DynamicBoundaryReason.UNRESOLVED_METHOD_DISPATCH,
            ),
        )

    def test_dynamic_code_execution_eval_and_exec(self) -> None:
        source = (
            "def run_dynamic(code_str):\n"
            "    exec(code_str)\n"
            "    val = eval('1 + 1')\n"
            "    return val\n"
        )
        mod_sem = self._build_dynamic_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            DynamicBoundaryCompleteness.PARTIAL,
        )
        fn_sem = mod_sem.functions[0]
        self.assertEqual(2, len(fn_sem.boundaries))
        for b in fn_sem.boundaries:
            self.assertIs(b.kind, DynamicBoundaryKind.DYNAMIC_CODE_EXECUTION)
            self.assertIs(b.reason, DynamicBoundaryReason.DYNAMIC_CODE_EXECUTION)

    def test_dynamic_import_detection(self) -> None:
        source = (
            "import importlib\n\n"
            "def load_plugin(name):\n"
            "    mod1 = importlib.import_module(name)\n"
            "    mod2 = __import__(name)\n"
            "    return mod1, mod2\n"
        )
        mod_sem = self._build_dynamic_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            DynamicBoundaryCompleteness.PARTIAL,
        )
        fn_sem = mod_sem.functions[0]
        self.assertEqual(2, len(fn_sem.boundaries))
        for b in fn_sem.boundaries:
            self.assertIs(b.kind, DynamicBoundaryKind.DYNAMIC_IMPORT)
            self.assertIs(b.reason, DynamicBoundaryReason.DYNAMIC_IMPORT)

    def test_static_import_produces_no_dynamic_boundary(self) -> None:
        source = (
            "import json\n"
            "from os import path\n\n"
            "def render():\n"
            "    return json.dumps({'path': path.exists('/tmp')})\n"
        )
        mod_sem = self._build_dynamic_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            DynamicBoundaryCompleteness.COMPLETE,
        )
        self.assertEqual(0, len(mod_sem.functions[0].boundaries))
        self.assertIs(
            mod_sem.functions[0].completeness,
            DynamicBoundaryCompleteness.COMPLETE,
        )
        self.assertEqual(0, len(mod_sem.functions[0].uncertainty_reasons))

    def test_static_getattr_does_not_trigger_dynamic_boundary(self) -> None:
        source = "def read_const(obj):\n    return getattr(obj, 'static_name', None)\n"
        mod_sem = self._build_dynamic_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            DynamicBoundaryCompleteness.COMPLETE,
        )
        self.assertEqual(0, len(mod_sem.functions[0].boundaries))

    def test_monkey_patching_detection(self) -> None:
        source = (
            "import sys\n\n"
            "def patch_env(k, v):\n"
            "    globals()[k] = v\n"
            "    sys.modules[k] = v\n"
        )
        mod_sem = self._build_dynamic_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            DynamicBoundaryCompleteness.PARTIAL,
        )
        fn_sem = mod_sem.functions[0]
        self.assertEqual(2, len(fn_sem.boundaries))
        for b in fn_sem.boundaries:
            self.assertIs(b.kind, DynamicBoundaryKind.MONKEY_PATCHING_DETECTED)
            self.assertIs(
                b.reason,
                DynamicBoundaryReason.MONKEY_PATCHING_DETECTED,
            )

    def test_runtime_code_generation_detection(self) -> None:
        source = (
            "import types\n\n"
            "def construct_fn(co):\n"
            "    return types.FunctionType(co, globals())\n"
        )
        mod_sem = self._build_dynamic_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            DynamicBoundaryCompleteness.PARTIAL,
        )
        fn_sem = mod_sem.functions[0]
        self.assertEqual(1, len(fn_sem.boundaries))
        self.assertIs(
            fn_sem.boundaries[0].kind,
            DynamicBoundaryKind.RUNTIME_CODE_GENERATION,
        )

    def test_clean_function_has_complete_dynamic_semantics(self) -> None:
        source = "def compute(a, b):\n    return a * b + 1\n"
        mod_sem = self._build_dynamic_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            DynamicBoundaryCompleteness.COMPLETE,
        )
        self.assertEqual(0, len(mod_sem.functions[0].boundaries))

    def test_dynamic_boundary_limit_bounded_partial(self) -> None:
        # 70 eval statements (> 64 limit)
        lines = ["def massive_eval(x):\n"]
        for i in range(70):
            lines.append(f"    v{i} = eval(f'x + {i}')\n")
        source = "".join(lines)

        mod_sem = self._build_dynamic_semantics("app", source)
        fn_sem = mod_sem.functions[0]

        # Graceful degradation to PARTIAL with limit reason (no exception)
        self.assertIs(
            fn_sem.completeness,
            DynamicBoundaryCompleteness.PARTIAL,
        )
        self.assertIn(
            DynamicBoundaryReason.DYNAMIC_BOUNDARY_LIMIT_REACHED,
            fn_sem.uncertainty_reasons,
        )
        self.assertLessEqual(len(fn_sem.boundaries), 64)

    def test_forged_boundary_id_rejected(self) -> None:
        source = "def run(code):\n    exec(code)\n"
        mod_sem = self._build_dynamic_semantics("app", source)
        fn_sem = mod_sem.functions[0]

        forged_b = replace(
            fn_sem.boundaries[0],
            boundary_id="forged" * 12 + "1234",
        )
        forged_fn = replace(fn_sem, boundaries=(forged_b,))
        forged_mod = replace(mod_sem, functions=(forged_fn,))

        with self.assertRaises(VerifierContractError):
            validate_module_dynamic_semantics(
                forged_mod,
                mod_sem.module_id,
                mod_sem.source_sha256,
                LanguageId.PYTHON,
            )

    def test_deterministic_dynamic_semantics_identity(self) -> None:
        source = "def dispatch(obj, name):\n    return getattr(obj, name)\n"
        res_1 = self._build_dynamic_semantics("app", source)
        res_2 = self._build_dynamic_semantics("app", source)

        self.assertEqual(res_1.result_id, res_2.result_id)
        self.assertEqual(
            res_1.functions[0].boundaries[0].boundary_id,
            res_2.functions[0].boundaries[0].boundary_id,
        )

    # -------------------------------------------------------------
    # Helper methods
    # -------------------------------------------------------------

    def _build_dynamic_semantics(
        self,
        module_id: str,
        source: str,
    ) -> ModuleDynamicSemantics:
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
        return analyze_module_dynamic_semantics(
            snapshot,
            module,
            LanguageId.PYTHON,
        )
