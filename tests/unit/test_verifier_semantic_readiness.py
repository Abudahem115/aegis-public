"""Deterministic unit tests for semantic readiness gate (M15.3)."""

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
    ModuleSemanticReadiness,
    SemanticReadinessCompleteness,
    analyze_module_semantic_readiness,
    validate_module_semantic_readiness,
)

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


class SemanticReadinessGateTests(unittest.TestCase):
    """Verify function-scoped semantic readiness evaluation and reason aggregation."""

    def test_clean_function_readiness_is_complete(self) -> None:
        source = "def add(a, b):\n    return a + b\n"
        readiness = self._build_semantic_readiness("app", source)

        self.assertIs(
            readiness.completeness,
            SemanticReadinessCompleteness.COMPLETE,
        )
        self.assertEqual(1, len(readiness.functions))
        fn = readiness.functions[0]
        self.assertIs(fn.completeness, SemanticReadinessCompleteness.COMPLETE)
        self.assertEqual((), fn.uncertainty_reasons)

    def test_exception_boundary_makes_function_partial(self) -> None:
        source = (
            "def handle_err():\n"
            "    try:\n"
            "        x = 1\n"
            "    except Exception:\n"
            "        x = 2\n"
            "    return x\n"
        )
        readiness = self._build_semantic_readiness("app", source)

        self.assertIs(
            readiness.completeness,
            SemanticReadinessCompleteness.PARTIAL,
        )
        fn = readiness.functions[0]
        self.assertIs(fn.completeness, SemanticReadinessCompleteness.PARTIAL)
        self.assertIn("EXCEPTION_FLOW_NOT_MODELED", fn.uncertainty_reasons)

    def test_dynamic_boundary_makes_function_partial(self) -> None:
        source = (
            "def handle_dynamic(obj, name, x):\n"
            "    handler = getattr(obj, name)\n"
            "    handler(x)\n"
        )
        readiness = self._build_semantic_readiness("app", source)

        self.assertIs(
            readiness.completeness,
            SemanticReadinessCompleteness.PARTIAL,
        )
        fn = readiness.functions[0]
        self.assertIs(fn.completeness, SemanticReadinessCompleteness.PARTIAL)
        self.assertIn("DYNAMIC_ATTRIBUTE_ACCESS", fn.uncertainty_reasons)
        self.assertIn("UNRESOLVED_METHOD_DISPATCH", fn.uncertainty_reasons)

    def test_comprehension_filter_makes_function_partial(self) -> None:
        source = (
            "def filter_items(values):\n    return [x for x in values if check(x)]\n"
        )
        readiness = self._build_semantic_readiness("app", source)

        self.assertIs(
            readiness.completeness,
            SemanticReadinessCompleteness.PARTIAL,
        )
        fn = readiness.functions[0]
        self.assertIs(fn.completeness, SemanticReadinessCompleteness.PARTIAL)
        self.assertIn(
            "COMPREHENSION_FILTER_SEMANTICS_PARTIAL",
            fn.uncertainty_reasons,
        )

    def test_dynamic_subscript_key_makes_function_partial(self) -> None:
        source = (
            "def update_dict(data, key):\n    data[key] = input()\n    return data\n"
        )
        readiness = self._build_semantic_readiness("app", source)

        self.assertIs(
            readiness.completeness,
            SemanticReadinessCompleteness.PARTIAL,
        )
        fn = readiness.functions[0]
        self.assertIs(fn.completeness, SemanticReadinessCompleteness.PARTIAL)
        self.assertIn(
            "DYNAMIC_SUBSCRIPT_KEY_NOT_MODELED",
            fn.uncertainty_reasons,
        )

    def test_modeled_literal_locations_flag_downstream_integration_not_available(
        self,
    ) -> None:
        source = (
            "def handle_cmd(obj):\n"
            "    obj.command = input()\n"
            "    os.system(obj.command)\n"
        )
        readiness = self._build_semantic_readiness("app", source)

        self.assertIs(
            readiness.completeness,
            SemanticReadinessCompleteness.PARTIAL,
        )
        fn = readiness.functions[0]
        self.assertIs(fn.completeness, SemanticReadinessCompleteness.PARTIAL)
        self.assertIn(
            "DOWNSTREAM_SEMANTIC_INTEGRATION_NOT_AVAILABLE",
            fn.uncertainty_reasons,
        )

    def test_scope_isolation_between_safe_and_unsafe_functions(self) -> None:
        source = "def good():\n    return 'fixed'\n\ndef bad():\n    exec(input())\n"
        readiness = self._build_semantic_readiness("app", source)

        self.assertEqual(2, len(readiness.functions))
        fn_good = next(
            f for f in readiness.functions if f.definition_id.endswith(":good")
        )
        fn_bad = next(
            f for f in readiness.functions if f.definition_id.endswith(":bad")
        )

        # Isolated: safe function is COMPLETE without contamination from bad function
        self.assertIs(
            fn_good.completeness,
            SemanticReadinessCompleteness.COMPLETE,
        )
        self.assertEqual((), fn_good.uncertainty_reasons)

        self.assertIs(
            fn_bad.completeness,
            SemanticReadinessCompleteness.PARTIAL,
        )
        self.assertIn("DYNAMIC_CODE_EXECUTION", fn_bad.uncertainty_reasons)

    def test_preserves_multiple_uncertainty_reasons(self) -> None:
        source = (
            "def multi_uncertain(data, key):\n"
            "    try:\n"
            "        data[key] = 1\n"
            "    except Exception:\n"
            "        pass\n"
        )
        readiness = self._build_semantic_readiness("app", source)

        fn = readiness.functions[0]
        self.assertIs(fn.completeness, SemanticReadinessCompleteness.PARTIAL)
        self.assertIn("EXCEPTION_FLOW_NOT_MODELED", fn.uncertainty_reasons)
        self.assertIn(
            "DYNAMIC_SUBSCRIPT_KEY_NOT_MODELED",
            fn.uncertainty_reasons,
        )
        # Verify canonical alphabetical ordering of reasons
        self.assertEqual(
            list(fn.uncertainty_reasons),
            sorted(fn.uncertainty_reasons),
        )

    def test_forged_readiness_id_rejected(self) -> None:
        source = "def clean():\n    return 42\n"
        readiness = self._build_semantic_readiness("app", source)

        forged_fn = replace(
            readiness.functions[0],
            readiness_id="forged" * 12 + "1234",
        )
        forged_mod = replace(readiness, functions=(forged_fn,))

        with self.assertRaises(VerifierContractError):
            validate_module_semantic_readiness(
                forged_mod,
                readiness.module_id,
                readiness.source_sha256,
                LanguageId.PYTHON,
            )

    def test_deterministic_readiness_identity(self) -> None:
        source = "def handle(obj, name):\n    return getattr(obj, name)\n"
        res_1 = self._build_semantic_readiness("app", source)
        res_2 = self._build_semantic_readiness("app", source)

        self.assertEqual(res_1.result_id, res_2.result_id)
        self.assertEqual(
            res_1.functions[0].readiness_id,
            res_2.functions[0].readiness_id,
        )

    # -------------------------------------------------------------
    # Helper methods
    # -------------------------------------------------------------

    def _build_semantic_readiness(
        self,
        module_id: str,
        source: str,
    ) -> ModuleSemanticReadiness:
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
        return analyze_module_semantic_readiness(
            snapshot,
            module,
            LanguageId.PYTHON,
        )
