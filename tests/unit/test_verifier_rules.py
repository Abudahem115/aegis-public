"""Closure tests for the first versioned pre-solver Python CWE rule."""

import dataclasses
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import cast
from unittest.mock import patch

from tree_sitter import Node, Tree, TreeCursor

from core_engine.exceptions import VerifierContractError, VerifierResourceLimitError
from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot, validate_file
from core_engine.verifiers import (
    ModuleCFG,
    ModuleDataFlow,
    ModuleTaint,
    TaintRuleResult,
    VerificationExecutionStatus,
    analyze_module_taint,
    build_module_cfg,
    build_module_data_flow,
    evaluate_taint_rule,
    validate_taint_rule_definition,
    validate_taint_rule_result,
)
from core_engine.verifiers.languages.python import (
    PythonCFGBuilderPlugin,
    PythonDataFlowBuilderPlugin,
    PythonTaintAnalyzerPlugin,
)
from core_engine.verifiers.rules.languages.python import (
    python_cwe_78_os_system_rule,
)


class PythonCWE78RuleTests(unittest.TestCase):
    def test_reviewed_rule_identity_policy_and_sink_are_explicit(self) -> None:
        rule = python_cwe_78_os_system_rule()

        self.assertEqual("0.2.0", rule.rule_schema_version)
        self.assertEqual("AEGIS.PYTHON.CWE-78.OS-SYSTEM", rule.rule_id)
        self.assertEqual("1.0.0", rule.rule_version)
        self.assertEqual("CWE-78", rule.cwe_id)
        self.assertEqual(
            "aegis.python.cwe-78.os-system.full-pipeline",
            rule.analysis_profile_id,
        )
        self.assertEqual("1.0.0", rule.analysis_profile_version)
        self.assertEqual((("input",),), rule.taint_policy.source_call_targets)
        self.assertEqual((("os", "system"),), rule.taint_policy.sink_call_targets)
        self.assertEqual((0,), rule.sinks[0].argument_indices)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            rule.rule_version = "changed"  # type: ignore[misc]

    def test_taint_flow_becomes_candidate_without_solver_or_finding(self) -> None:
        _, _, _, _, taint, result = self._build(
            "def run():\n"
            "    first = input()\n"
            "    second = first\n"
            "    os.system(second)\n"
        )
        candidate = result.candidates[0]

        self.assertEqual("0.1.0", result.rule_result_schema_version)
        self.assertIs(
            result.execution_status,
            VerificationExecutionStatus.COMPLETE,
        )
        self.assertEqual(1, len(result.candidates))
        self.assertEqual(2, len(candidate.evidence_definition_ids))
        self.assertEqual(taint.functions[0].flows[0].flow_id, candidate.taint_flow_id)
        self.assertFalse(hasattr(candidate, "solver_result"))
        self.assertFalse(hasattr(result, "findings"))
        self.assertIn("Possible CWE-78 candidate", candidate.message)

    def test_clean_reassignment_produces_no_candidate_and_no_safe_claim(self) -> None:
        _, _, _, _, _, result = self._build(
            "def run():\n"
            "    value = input()\n"
            "    value = 'fixed'\n"
            "    os.system(value)\n"
        )

        self.assertEqual((), result.candidates)
        self.assertIs(
            result.execution_status,
            VerificationExecutionStatus.COMPLETE,
        )

    def test_only_selected_sink_argument_becomes_a_candidate(self) -> None:
        _, _, _, _, taint, result = self._build(
            "def run():\n    os.system('fixed', input())\n"
        )

        self.assertEqual(1, len(taint.functions[0].flows))
        self.assertEqual(1, taint.functions[0].flows[0].sink_argument_index)
        self.assertEqual((), result.candidates)

    def test_a_loop_no_longer_makes_the_result_partial(self) -> None:
        """This test used to be about a taint uncertainty that no longer exists.

        It manufactured one with a `for` loop, because every loop target was
        deferred as `iteration_element_flow` and that made any function
        containing a loop partial. The transfer from an iterable to its target
        is modeled now, so the loop is complete and the deferral is gone.

        There is no taint-layer partiality left to substitute: what remains is
        reported one layer earlier by the data flow, and
        `test_partial_upstream_data_flow_has_no_fabricated_candidate` below
        already covers that. So this asserts the property the change created
        rather than pretending the old one is still testable.
        """

        _, _, _, _, taint, result = self._build(
            "def run(items):\n"
            "    for item in items:\n"
            "        print(item)\n"
            "    os.system(input())\n"
        )

        self.assertEqual(1, len(result.candidates))
        self.assertIs(
            result.execution_status,
            VerificationExecutionStatus.COMPLETE,
        )
        self.assertEqual((), result.uncertainties)
        self.assertTrue(
            all(not function.unsupported for function in taint.functions)
        )

    def test_partial_upstream_data_flow_has_no_fabricated_candidate(self) -> None:
        # `else` is deliberate. try/except is modeled by the CFG now, so
        # this needs a clause that still is not, or it stops testing that
        # upstream partiality propagates and starts testing `try` itself.
        _, _, _, _, _, result = self._build(
            "def run():\n"
            "    try:\n"
            "        os.system(input())\n"
            "    except Exception:\n"
            "        pass\n"
            "    else:\n"
            "        pass\n"
        )

        self.assertEqual((), result.candidates)
        self.assertIs(
            result.execution_status,
            VerificationExecutionStatus.PARTIAL,
        )
        self.assertIn(
            "upstream_data_flow_partial",
            {value.syntax_kind for value in result.uncertainties},
        )

    def test_same_policy_identity_with_changed_content_is_rejected_by_digest(
        self,
    ) -> None:
        _, _, _, _, taint, _ = self._build("def run():\n    os.system(input())\n")
        rule = python_cwe_78_os_system_rule()
        changed_policy = replace(
            rule.taint_policy,
            source_call_targets=(("read_input",),),
        )
        changed_rule = replace(rule, taint_policy=changed_policy)

        with self.assertRaises(VerifierContractError):
            evaluate_taint_rule(taint, changed_rule)

    def test_malformed_rule_sink_arguments_fail_before_sorting(self) -> None:
        rule = python_cwe_78_os_system_rule()
        malformed_sink = replace(
            rule.sinks[0],
            argument_indices=cast(tuple[int, ...], [0]),
        )

        with self.assertRaises(VerifierContractError):
            validate_taint_rule_definition(replace(rule, sinks=(malformed_sink,)))

    def test_malformed_module_taint_fails_without_aggregate_length_crash(self) -> None:
        _, _, _, _, taint, _ = self._build("def run():\n    os.system(input())\n")
        malformed_function = replace(
            taint.functions[0],
            flows=cast(tuple[object, ...], 7),
        )
        malformed_taint = replace(taint, functions=(malformed_function,))

        with self.assertRaises(VerifierContractError):
            evaluate_taint_rule(
                malformed_taint,
                python_cwe_78_os_system_rule(),
            )

    def test_forged_result_cannot_omit_an_eligible_flow(self) -> None:
        _, _, _, _, taint, result = self._build("def run():\n    os.system(input())\n")
        forged = replace(result, candidates=())

        with self.assertRaises(VerifierContractError):
            validate_taint_rule_result(
                forged,
                taint,
                python_cwe_78_os_system_rule(),
            )

    def test_malformed_candidate_evidence_fails_without_hashing_crash(self) -> None:
        _, _, _, _, taint, result = self._build("def run():\n    os.system(input())\n")
        malformed_candidate = replace(
            result.candidates[0],
            evidence_definition_ids=cast(tuple[str, ...], ([],)),
        )
        malformed = replace(result, candidates=(malformed_candidate,))

        with self.assertRaises(VerifierContractError):
            validate_taint_rule_result(
                malformed,
                taint,
                python_cwe_78_os_system_rule(),
            )

    def test_result_is_deterministic_immutable_and_native_object_free(self) -> None:
        _, _, _, _, taint, first = self._build("def run():\n    os.system(input())\n")
        second = evaluate_taint_rule(taint, python_cwe_78_os_system_rule())

        self.assertEqual(first, second)
        self.assertFalse(self._contains_native_syntax_object(first))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            first.rule_id = "changed"  # type: ignore[misc]

    def test_fact_inspection_budget_fails_with_typed_resource_error(self) -> None:
        _, _, _, _, taint, _ = self._build("def run():\n    os.system(input())\n")

        with (
            self.assertRaises(VerifierResourceLimitError),
            patch(
                "core_engine.verifiers.rules.evaluate_taint_rule."
                "MAX_RULE_FACT_INSPECTIONS_PER_MODULE",
                0,
            ),
        ):
            evaluate_taint_rule(taint, python_cwe_78_os_system_rule())

    def _build(
        self,
        source: str,
    ) -> tuple[
        FileSnapshot,
        ProjectModule,
        ModuleCFG,
        ModuleDataFlow,
        ModuleTaint,
        TaintRuleResult,
    ]:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name, "sample.py")
        path.write_text(source, encoding="utf-8")
        snapshot = validate_file(path, directory.name)
        registry = create_language_registry((PythonLanguagePlugin(),))
        module = create_project_module(
            snapshot,
            "sample.py",
            LanguageId.PYTHON,
            registry,
        )
        graph = build_module_cfg(
            snapshot,
            module,
            LanguageId.PYTHON,
            PythonCFGBuilderPlugin(),
        )
        data_flow = build_module_data_flow(
            snapshot,
            module,
            graph,
            LanguageId.PYTHON,
            PythonDataFlowBuilderPlugin(),
        )
        rule = python_cwe_78_os_system_rule()
        taint = analyze_module_taint(
            snapshot,
            module,
            graph,
            data_flow,
            LanguageId.PYTHON,
            rule.taint_policy,
            PythonTaintAnalyzerPlugin(),
        )
        result = evaluate_taint_rule(taint, rule)
        return snapshot, module, graph, data_flow, taint, result

    def _contains_native_syntax_object(self, value: object) -> bool:
        if isinstance(value, (Node, Tree, TreeCursor)):
            return True
        if dataclasses.is_dataclass(value):
            return any(
                self._contains_native_syntax_object(getattr(value, field.name))
                for field in dataclasses.fields(value)
            )
        if isinstance(value, tuple):
            return any(
                self._contains_native_syntax_object(item)
                for item in cast(tuple[object, ...], value)
            )
        return False


if __name__ == "__main__":
    unittest.main()
