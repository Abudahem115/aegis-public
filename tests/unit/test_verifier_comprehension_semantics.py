"""Deterministic unit tests for comprehension semantics (M15.1)."""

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
    ComprehensionCompleteness,
    ComprehensionKind,
    ComprehensionUncertaintyReason,
    ModuleComprehensionSemantics,
    analyze_module_comprehension_semantics,
    validate_module_comprehension_semantics,
)

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


class ComprehensionSemanticsTests(unittest.TestCase):
    """Verify comprehension scoping, binding isolation, and uncertainty tracking."""

    def test_basic_list_comprehension_scope_and_bindings(self) -> None:
        source = (
            "def transform(values):\n"
            "    commands = [x for x in values]\n"
            "    return commands\n"
        )
        mod_sem = self._build_comprehension_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            ComprehensionCompleteness.COMPLETE,
        )
        self.assertEqual(1, len(mod_sem.functions))
        fn_sem = mod_sem.functions[0]
        self.assertEqual(1, len(fn_sem.facts))

        fact = fn_sem.facts[0]
        self.assertIs(fact.kind, ComprehensionKind.LIST)
        self.assertIs(fact.completeness, ComprehensionCompleteness.COMPLETE)
        self.assertEqual(0, len(fact.uncertainty_reasons))
        self.assertEqual(1, len(fact.bindings))
        self.assertEqual("x", fact.bindings[0].target_name)
        self.assertEqual(1, len(fact.iterable_spans))

    def test_outer_scope_isolation_no_leakage(self) -> None:
        source = (
            "def isolate_scope(values):\n"
            "    x = 'outer'\n"
            "    items = [x for x in values]\n"
            "    return x, items\n"
        )
        mod_sem = self._build_comprehension_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            ComprehensionCompleteness.COMPLETE,
        )
        fn_sem = mod_sem.functions[0]
        self.assertEqual(1, len(fn_sem.facts))
        fact = fn_sem.facts[0]
        self.assertEqual("x", fact.bindings[0].target_name)
        # Binding span is localized to the comprehension line (0-indexed line 2)
        self.assertEqual(2, fact.bindings[0].target_span.start_line)

    def test_comprehension_with_filter_becomes_partial(self) -> None:
        source = (
            "def filter_items(values):\n    return [x for x in values if check(x)]\n"
        )
        mod_sem = self._build_comprehension_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            ComprehensionCompleteness.PARTIAL,
        )
        fn_sem = mod_sem.functions[0]
        self.assertEqual(1, len(fn_sem.facts))
        fact = fn_sem.facts[0]
        self.assertIs(fact.completeness, ComprehensionCompleteness.PARTIAL)
        self.assertEqual(1, len(fact.filter_spans))
        self.assertIn(
            ComprehensionUncertaintyReason.COMPREHENSION_FILTER_SEMANTICS_PARTIAL,
            fact.uncertainty_reasons,
        )
        self.assertIn(
            ComprehensionUncertaintyReason.COMPREHENSION_FILTER_SEMANTICS_PARTIAL,
            fn_sem.uncertainty_reasons,
        )

    def test_nested_comprehension_becomes_partial(self) -> None:
        source = "def flatten(matrix):\n    return [x for row in matrix for x in row]\n"
        mod_sem = self._build_comprehension_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            ComprehensionCompleteness.PARTIAL,
        )
        fn_sem = mod_sem.functions[0]
        self.assertEqual(1, len(fn_sem.facts))
        fact = fn_sem.facts[0]
        self.assertIs(fact.completeness, ComprehensionCompleteness.PARTIAL)
        self.assertIn(
            ComprehensionUncertaintyReason.NESTED_COMPREHENSION_NOT_FULLY_MODELED,
            fact.uncertainty_reasons,
        )
        self.assertEqual(2, len(fact.bindings))
        target_names = {b.target_name for b in fact.bindings}
        self.assertEqual({"row", "x"}, target_names)
        self.assertEqual(2, len(fact.iterable_spans))

    def test_dictionary_comprehension_key_and_value(self) -> None:
        source = "def build_dict(items):\n    return {k: v for k, v in items}\n"
        mod_sem = self._build_comprehension_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            ComprehensionCompleteness.COMPLETE,
        )
        fn_sem = mod_sem.functions[0]
        self.assertEqual(1, len(fn_sem.facts))
        fact = fn_sem.facts[0]
        self.assertIs(fact.kind, ComprehensionKind.DICT)
        self.assertIsNotNone(fact.key_expression_span)
        self.assertIsNotNone(fact.result_expression_span)
        self.assertNotEqual(fact.key_expression_span, fact.result_expression_span)
        self.assertEqual(2, len(fact.bindings))
        target_names = {b.target_name for b in fact.bindings}
        self.assertEqual({"k", "v"}, target_names)

    def test_set_comprehension(self) -> None:
        source = "def build_set(values):\n    return {x for x in values}\n"
        mod_sem = self._build_comprehension_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            ComprehensionCompleteness.COMPLETE,
        )
        fn_sem = mod_sem.functions[0]
        self.assertEqual(1, len(fn_sem.facts))
        self.assertIs(fn_sem.facts[0].kind, ComprehensionKind.SET)

    def test_generator_expression_laziness_partial(self) -> None:
        source = "def gen_expr(values):\n    return (x for x in values)\n"
        mod_sem = self._build_comprehension_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            ComprehensionCompleteness.PARTIAL,
        )
        fn_sem = mod_sem.functions[0]
        self.assertEqual(1, len(fn_sem.facts))
        fact = fn_sem.facts[0]
        self.assertIs(fact.kind, ComprehensionKind.GENERATOR)
        self.assertIs(fact.completeness, ComprehensionCompleteness.PARTIAL)
        self.assertIn(
            ComprehensionUncertaintyReason.GENERATOR_EXPRESSION_LAZY_SEMANTICS_PARTIAL,
            fact.uncertainty_reasons,
        )

    def test_clean_function_without_comprehensions(self) -> None:
        source = "def add(a, b):\n    return a + b\n"
        mod_sem = self._build_comprehension_semantics("app", source)

        self.assertIs(
            mod_sem.completeness,
            ComprehensionCompleteness.COMPLETE,
        )
        self.assertEqual(0, len(mod_sem.functions[0].facts))

    def test_exceeded_comprehension_limit_becomes_partial(self) -> None:
        lines = ["def massive_comp(values):\n"]
        for i in range(70):
            lines.append(f"    v{i} = [x for x in values]\n")
        source = "".join(lines)

        mod_sem = self._build_comprehension_semantics("app", source)
        fn_sem = mod_sem.functions[0]

        self.assertIs(
            fn_sem.completeness,
            ComprehensionCompleteness.PARTIAL,
        )
        self.assertIn(
            ComprehensionUncertaintyReason.COMPREHENSION_LIMIT_REACHED,
            fn_sem.uncertainty_reasons,
        )
        self.assertLessEqual(len(fn_sem.facts), 64)

    def test_forged_fact_id_rejected(self) -> None:
        source = "def transform(values):\n    return [x for x in values]\n"
        mod_sem = self._build_comprehension_semantics("app", source)
        fn_sem = mod_sem.functions[0]

        forged_f = replace(
            fn_sem.facts[0],
            fact_id="forged" * 12 + "1234",
        )
        forged_fn = replace(fn_sem, facts=(forged_f,))
        forged_mod = replace(mod_sem, functions=(forged_fn,))

        with self.assertRaises(VerifierContractError):
            validate_module_comprehension_semantics(
                forged_mod,
                mod_sem.module_id,
                mod_sem.source_sha256,
                LanguageId.PYTHON,
            )

    def test_deterministic_comprehension_identity(self) -> None:
        source = "def transform(values):\n    return [x for x in values]\n"
        res_1 = self._build_comprehension_semantics("app", source)
        res_2 = self._build_comprehension_semantics("app", source)

        self.assertEqual(res_1.result_id, res_2.result_id)
        self.assertEqual(
            res_1.functions[0].facts[0].fact_id,
            res_2.functions[0].facts[0].fact_id,
        )

    # -------------------------------------------------------------
    # Helper methods
    # -------------------------------------------------------------

    def _build_comprehension_semantics(
        self,
        module_id: str,
        source: str,
    ) -> ModuleComprehensionSemantics:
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
        return analyze_module_comprehension_semantics(
            snapshot,
            module,
            LanguageId.PYTHON,
        )
