"""Closure tests for candidate-local path constraints and bounded Z3."""

import dataclasses
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import cast
from unittest.mock import patch

import z3
from tree_sitter import Node, Tree, TreeCursor

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot, validate_file
from core_engine.verifiers import (
    CandidatePathConstraint,
    ConstraintEvaluation,
    ModuleCFG,
    ModuleDataFlow,
    ModuleTaint,
    SolverLimits,
    SolverResult,
    TaintRuleResult,
    Z3SolverBackend,
    analyze_module_taint,
    build_candidate_path_constraint,
    build_module_cfg,
    build_module_data_flow,
    evaluate_taint_rule,
    solve_candidate_path_constraint,
)
from core_engine.verifiers.languages.python import (
    PythonCFGBuilderPlugin,
    PythonDataFlowBuilderPlugin,
    PythonPathConstraintBuilderPlugin,
    PythonTaintAnalyzerPlugin,
)
from core_engine.verifiers.rules.languages.python import (
    python_cwe_78_os_system_rule,
)


class CandidatePathSolverTests(unittest.TestCase):
    def test_straight_line_candidate_is_path_sat_without_a_finding(self) -> None:
        values = self._build("def run():\n    os.system(input())\n")
        constraint, evaluation = values[-2:]

        self.assertIs(evaluation.solver_result, SolverResult.SAT)
        self.assertEqual((), constraint.unsupported_reasons)
        self.assertIn("neutralization_not_modeled", constraint.limitations)
        self.assertFalse(hasattr(evaluation, "finding"))
        self.assertFalse(hasattr(evaluation, "message"))

    def test_false_literal_candidate_path_is_unsat(self) -> None:
        values = self._build("def run():\n    if False:\n        os.system(input())\n")
        constraint, evaluation = values[-2:]

        self.assertEqual(1, len(constraint.paths))
        self.assertEqual(1, len(constraint.paths[0].literals))
        self.assertTrue(constraint.paths[0].literals[0].expected_value)
        self.assertIs(evaluation.solver_result, SolverResult.UNSAT)

    def test_dynamic_truth_tests_are_not_unsafely_correlated(self) -> None:
        values = self._build(
            "def run(flag):\n"
            "    if flag:\n"
            "        return\n"
            "    if flag:\n"
            "        os.system(input())\n"
        )
        constraint, evaluation = values[-2:]

        self.assertNotEqual(
            constraint.paths[0].literals[0].predicate_id,
            constraint.paths[0].literals[1].predicate_id,
        )
        self.assertIn(
            "dynamic_condition_re_evaluation_not_correlated",
            constraint.limitations,
        )
        self.assertIs(evaluation.solver_result, SolverResult.SAT)

    def test_unsupported_condition_returns_unknown_without_invoking_z3(self) -> None:
        values = self._build_without_solving(
            "def run():\n"
            "    command = input()\n"
            "    if len(command):\n"
            "        return\n"
            "    os.system(command)\n"
        )
        graph, data_flow, rule_result, candidate, constraint = (
            values[2],
            values[3],
            values[5],
            values[5].candidates[0],
            values[6],
        )
        backend = Z3SolverBackend()

        with patch(
            "core_engine.verifiers.solver.z3_solver_backend.z3.Solver"
        ) as native_solver:
            evaluation = solve_candidate_path_constraint(
                constraint,
                graph,
                data_flow,
                rule_result,
                candidate,
                SolverLimits(),
                backend,
            )

        self.assertIs(evaluation.solver_result, SolverResult.UNKNOWN)
        self.assertIn(
            "condition_constrains_the_candidate_value",
            constraint.unsupported_reasons,
        )
        native_solver.assert_not_called()

    def test_a_relevant_cycle_is_encoded_but_not_claimed_exhaustive(self) -> None:
        """A loop used to discard the simple paths it did not stop existing.

        The enumerator walks simple paths and skips a back edge; it then threw
        away everything it had found and returned
        `cyclic_candidate_path_not_encoded`. Those paths were real. What the
        skip costs is exhaustiveness, and the formula is a disjunction, so the
        loss is one-directional: a satisfiable path is still a feasible path,
        while no satisfiable path no longer means infeasible.

        `exhaustive_paths` is how that is said, and the project verifier reads
        it -- SAT counts as coverage, UNSAT does not.
        """

        values = self._build(
            "def run(flag):\n"
            "    while flag:\n"
            "        flag = flag\n"
            "    os.system(input())\n"
        )
        constraint, evaluation = values[-2:]

        self.assertTrue(constraint.paths)
        self.assertEqual((), constraint.unsupported_reasons)
        self.assertFalse(constraint.exhaustive_paths)
        self.assertIs(evaluation.solver_result, SolverResult.SAT)

    def test_an_omitted_path_stops_unsat_counting_as_coverage(self) -> None:
        """The half of the change that keeps UNSAT from clearing a program.

        A candidate behind `if False:` solves UNSAT. Over an exhaustive formula
        that is a conclusive answer and the surface counts as evaluated; with a
        loop in the same function the formula is an under-approximation, so
        UNSAT only means no *simple* path was satisfiable, and the surface must
        stay unevaluated rather than be recorded as cleared.
        """

        import hashlib

        from core_engine.parsers import create_project_module
        from core_engine.validation import FileSnapshot
        from core_engine.verifiers.languages.python.python_project_verifier import (
            PythonProjectVerifier,
        )
        from local.cli.cli_default_project_verification_config import (
            cli_default_project_verification_config,
        )
        from local.cli.create_default_language_registry import (
            create_default_language_registry,
        )

        source = (
            "import os\n\n\ndef run(flag):\n"
            "    while flag:\n        flag = flag\n"
            "    if False:\n        os.system(input())\n"
        )
        payload = source.encode("utf-8")
        snapshot = FileSnapshot(
            path="app.py",
            content=payload,
            size_bytes=len(payload),
            non_empty_line_count=len(
                [line for line in source.split("\n") if line.strip()]
            ),
            sha256=hashlib.sha256(payload).hexdigest(),
        )
        module = create_project_module(
            snapshot, "app.py", LanguageId.PYTHON, create_default_language_registry()
        )
        result = PythonProjectVerifier(
            cli_default_project_verification_config()
        ).analyze(((snapshot, module),))

        self.assertIn(
            "family_coverage_modeled_surface_without_conclusive_evaluation",
            {item.reason_code for item in result.limitations},
        )

    def test_a_loop_free_function_claims_exhaustiveness(self) -> None:
        values = self._build(
            "def run(flag):\n    if flag:\n        os.system(input())\n"
        )
        constraint = values[-2]

        self.assertTrue(constraint.paths)
        self.assertTrue(constraint.exhaustive_paths)

    def test_formula_and_evaluation_are_deterministic_and_native_free(self) -> None:
        first = self._build(
            "def run(flag):\n    if flag:\n        os.system(input())\n"
        )
        second_constraint = build_candidate_path_constraint(
            first[0],
            first[1],
            first[2],
            first[3],
            first[4],
            python_cwe_78_os_system_rule(),
            first[5],
            first[5].candidates[0],
            LanguageId.PYTHON,
            PythonPathConstraintBuilderPlugin(),
        )
        second_evaluation = solve_candidate_path_constraint(
            second_constraint,
            first[2],
            first[3],
            first[5],
            first[5].candidates[0],
            SolverLimits(),
            Z3SolverBackend(),
        )

        self.assertEqual(first[6], second_constraint)
        self.assertEqual(first[7], second_evaluation)
        self.assertFalse(self._contains_native_object(first[6]))
        self.assertFalse(self._contains_native_object(first[7]))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            first[6].constraint_id = "changed"  # type: ignore[misc]

    def test_forged_formula_is_rejected_before_solver_execution(self) -> None:
        """Emptying the paths leaves predicates naming branches nothing takes.

        An empty path set is not a forgery on its own -- it is how the
        encoder says no route supports the claim, and the solver reads it
        as UNSAT. What cannot be true is an empty set beside the predicates
        its paths were supposed to name, and that is what tampering leaves.
        """

        values = self._build(
            "def run(flag):\n    if flag:\n        os.system(input())\n"
        )
        self.assertTrue(values[6].predicates)
        forged = replace(values[6], paths=())

        with (
            patch(
                "core_engine.verifiers.solver.z3_solver_backend.z3.Solver"
            ) as native_solver,
            self.assertRaises(VerifierContractError),
        ):
            solve_candidate_path_constraint(
                forged,
                values[2],
                values[3],
                values[5],
                values[5].candidates[0],
                SolverLimits(),
                Z3SolverBackend(),
            )

        native_solver.assert_not_called()

    def test_malformed_sort_key_fails_closed_without_type_crash(self) -> None:
        values = self._build(
            "def run(flag):\n    if flag:\n        os.system(input())\n"
        )
        malformed_predicate = replace(
            values[6].predicates[0],
            predicate_id=cast(str, 42),
        )
        forged = replace(values[6], predicates=(malformed_predicate,))

        with self.assertRaises(VerifierContractError):
            solve_candidate_path_constraint(
                forged,
                values[2],
                values[3],
                values[5],
                values[5].candidates[0],
                SolverLimits(),
                Z3SolverBackend(),
            )

    def test_invalid_solver_limits_fail_before_backend_execution(self) -> None:
        values = self._build("def run():\n    os.system(input())\n")
        backend = Z3SolverBackend()

        with (
            patch.object(backend, "solve") as solve,
            self.assertRaises(VerifierContractError),
        ):
            solve_candidate_path_constraint(
                values[6],
                values[2],
                values[3],
                values[5],
                values[5].candidates[0],
                SolverLimits(timeout_ms=0),
                backend,
            )

        solve.assert_not_called()

    def test_native_unknown_is_preserved_as_local_solver_unknown(self) -> None:
        values = self._build_without_solving("def run():\n    os.system(input())\n")

        with (
            patch(
                "core_engine.verifiers.solver.z3_solver_backend.z3.Solver.check",
                return_value=z3.unknown,
            ),
            patch(
                "core_engine.verifiers.solver.z3_solver_backend.z3.Solver.reason_unknown",
                return_value="timeout",
            ),
        ):
            evaluation = solve_candidate_path_constraint(
                values[6],
                values[2],
                values[3],
                values[5],
                values[5].candidates[0],
                SolverLimits(timeout_ms=1, resource_limit=1),
                Z3SolverBackend(),
            )

        self.assertIs(evaluation.solver_result, SolverResult.UNKNOWN)
        self.assertEqual("solver_resource_or_timeout", evaluation.reason)
        self.assertEqual(1, evaluation.solver_timeout_ms)
        self.assertEqual(1, evaluation.solver_resource_limit)

    def test_path_count_budget_becomes_unknown_without_partial_formula(self) -> None:
        with patch(
            "core_engine.verifiers.constraints.enumerate_candidate_cfg_paths."
            "MAX_CANDIDATE_PATHS",
            0,
        ):
            values = self._build(
                "def run(flag):\n    if flag:\n        os.system(input())\n"
            )
        constraint, evaluation = values[-2:]

        self.assertEqual((), constraint.paths)
        self.assertEqual((), constraint.predicates)
        self.assertEqual(
            ("candidate_path_budget_exceeded",),
            constraint.unsupported_reasons,
        )
        self.assertIs(evaluation.solver_result, SolverResult.UNKNOWN)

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
        CandidatePathConstraint,
        ConstraintEvaluation,
    ]:
        values = self._build_without_solving(source)
        evaluation = solve_candidate_path_constraint(
            values[6],
            values[2],
            values[3],
            values[5],
            values[5].candidates[0],
            SolverLimits(),
            Z3SolverBackend(),
        )
        return (*values, evaluation)

    def _build_without_solving(
        self,
        source: str,
    ) -> tuple[
        FileSnapshot,
        ProjectModule,
        ModuleCFG,
        ModuleDataFlow,
        ModuleTaint,
        TaintRuleResult,
        CandidatePathConstraint,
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
        module_taint = analyze_module_taint(
            snapshot,
            module,
            graph,
            data_flow,
            LanguageId.PYTHON,
            rule.taint_policy,
            PythonTaintAnalyzerPlugin(),
        )
        rule_result = evaluate_taint_rule(module_taint, rule)
        self.assertTrue(rule_result.candidates)
        constraint = build_candidate_path_constraint(
            snapshot,
            module,
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
            rule_result.candidates[0],
            LanguageId.PYTHON,
            PythonPathConstraintBuilderPlugin(),
        )
        return (
            snapshot,
            module,
            graph,
            data_flow,
            module_taint,
            rule_result,
            constraint,
        )

    def _contains_native_object(self, value: object) -> bool:
        if isinstance(value, (Node, Tree, TreeCursor, z3.AstRef)):
            return True
        if dataclasses.is_dataclass(value):
            return any(
                self._contains_native_object(getattr(value, field.name))
                for field in dataclasses.fields(value)
            )
        if isinstance(value, tuple):
            return any(
                self._contains_native_object(item)
                for item in cast(tuple[object, ...], value)
            )
        return False


if __name__ == "__main__":
    unittest.main()
